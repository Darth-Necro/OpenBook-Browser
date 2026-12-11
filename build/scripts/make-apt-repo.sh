#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# OpenBook — signed APT repository publisher.
#
# Usage:
#   make-apt-repo.sh --pool DIR --out DIR --approval FILE [--approval-keyring FILE]
#                    [--approval-signer FPRS] [--suite stable] [--component main]
#                    [--valid-seconds N]                       # consumer channel
#   make-apt-repo.sh --pool DIR --out DIR --dev-channel [--component main]
#                    [--valid-seconds N]                       # suite 'dev' only
#   make-apt-repo.sh --out DIR --rollback                      # flip to previous
#
# Channel policy (OB6-13, APT side):
#   * The CONSUMER channel (any suite other than 'dev') is published ONLY with
#     --approval FILE: a signed candidate approval (<candidate>.approval.json +
#     detached FILE.asc). The signature is verified with gpgv --status-fd against
#     an ISOLATED keyring (--approval-keyring / OPENBOOK_APPROVAL_KEYRING) and the
#     signer is pinned by build/scripts/pin-signer.sh to the operator allowlist
#     (--approval-signer / OPENBOOK_APPROVAL_SIGNERS, full 40-hex fingerprints);
#     approval.signing_identity must be in that allowlist AND be the key that
#     actually signed. The approval must be promotable (no dev_override), younger
#     than freshness.evidence_max_age_seconds (pin-currency within its own bound,
#     no future stamps), carry well-formed evidence signers (optionally a subset of
#     --evidence-signer / OPENBOOK_EVIDENCE_SIGNERS) and the checkout's policy-pins
#     digest. Every .deb in --pool must hash to candidate.sha256 (or be
#     byte-identical to an object already live in this repo), its control
#     Version must equal candidate.version, classification must be "release",
#     and every mandatory gate must be PASS against this candidate's hash.
#     Every stanza the published index names must BE the approved candidate.
#   * --dev-channel publishes ONLY to a suite named 'dev', writes a
#     DEV-UNPROMOTABLE marker into the snapshot, and refuses consumer suites.
#   * --approval and --dev-channel are mutually exclusive; without either the
#     publisher REFUSES (exit 8). A --dev-channel snapshot can never be promoted
#     to a consumer suite; --approval refuses an --out that is serving one.
#
# Index semantics (OB6-05): standard Debian NEWEST-ONLY. The Packages index
# carries EXACTLY ONE stanza per (Package, Architecture), naming the newest
# version among the .debs in --pool. Older pool objects (from earlier publishes,
# or older versions in --pool) are RETAINED in pool/ but not indexed, so a client
# still holding an earlier valid, signed index can fetch its .deb. A version is
# IMMUTABLE: re-publishing an already-live (Package, Version, Architecture) with
# different bytes is refused (exit 9) — the live object is never replaced.
#
# Snapshots / rollback: every publish is a complete snapshot under
# $OUT/.snapshots; $OUT/current and $OUT/.previous are symlinks to the live and
# immediately-previous validated snapshots. --rollback atomically flips current
# back to .previous WITHOUT re-signing or re-publishing any bytes (refused if the
# previous Release's Valid-Until has passed, or no previous snapshot exists).
# Before the flip, pool objects of the snapshot being rolled back FROM are
# hard-linked into the target's pool (never overwriting), so a client holding
# the still-valid newer index can still fetch its .deb after the rollback.
#
# Signer identity: OPENBOOK_APT_SIGN_KEY is ENFORCED, not merely preferred. gpg's
# --default-key is SILENTLY IGNORED when the named key is absent (it signs with
# whatever secret key it can find and exits 0), so a real signing failure looked
# like a successful publish and a repo could go out under an unintended key. The
# key is resolved to EXACTLY ONE secret key, signing uses the mandatory
# --local-user, and the produced InRelease/Release.gpg are re-verified against
# that key's fingerprints with --status-fd records + pin-signer.sh.
#
# Retained properties from earlier rounds (see docs/UPDATE-CHANNEL.md):
#   T3-12/13  hash-bearing Release (SHA256 over Packages) + deliberate epoch
#   OBT4-09   atomic, fail-preserving publication (single symlink rename)
#   OBT4-10   bounded freshness: Valid-Until = publication time + window
#   OBT5-06   package SELECTION by parsed control metadata, not filename
#   OBT5-07   published tree readable/traversable by a distinct serving account
#   OBT5-08   whole transaction under flock($OUT/.publish.lock)
#   OBT5-09   legacy real-dir dists/pool migrated to symlinks + post-swap check
#
# Exit codes: 0 published; 2 usage; 3 pool; 4 missing tool; 5 candidate/signing/
# rollback-target invalid; 6 swap failed; 7 lock held; 8 channel policy or
# approval refused; 9 same-version immutability violated. On every nonzero exit
# the previously published repo is left byte-for-byte intact.
set -euo pipefail
PROG="$(basename "$0")"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PIN_SIGNER="$HERE/pin-signer.sh"
POOL="" OUT="" SUITE="stable" SUITE_SET=0 COMPONENT="main" ARCH="amd64"
APPROVAL="" DEV_CHANNEL=0 ROLLBACK=0
APPROVAL_KEYRING="${OPENBOOK_APPROVAL_KEYRING:-}"
APPROVAL_SIGNERS="${OPENBOOK_APPROVAL_SIGNERS:-}"
# Optional pin of the keys allowed to have endorsed the evidence the approval rests on
# (full 40-hex fingerprints, comma separated); when set, approval.evidence_signers must be a subset.
EVIDENCE_SIGNERS="${OPENBOOK_EVIDENCE_SIGNERS:-}"
# The REPOSITORY-pinned requirement set the approval must cover: release/mandatory-
# gates.json UNION the acceptance_gates of every component release/scope-manifest.json
# ships. Read from the checkout this script lives in (override only for tests), never
# from the approval, so a 1-gate approval cannot publish.
# The policy that defines approval is the checkout's, pinned by release/policy-pins.json.
# There is deliberately NO environment override: an ambient variable must not be able to
# redefine what production approval requires.
GATES_POLICY="$HERE/../../release/mandatory-gates.json"
SCOPE_MANIFEST="$HERE/../../release/scope-manifest.json"
POLICY_PINS="$HERE/../../release/policy-pins.json"
# Default freshness window: 7 days. Override with --valid-seconds or
# OPENBOOK_APT_VALID_SECONDS. Must be > 0; publication time + this = Valid-Until.
VALID_SECONDS="${OPENBOOK_APT_VALID_SECONDS:-604800}"
while [[ $# -gt 0 ]]; do case "$1" in
  --pool) POOL="${2:?}"; shift 2;;
  --out) OUT="${2:?}"; shift 2;;
  --suite) SUITE="${2:?}"; SUITE_SET=1; shift 2;;
  --component) COMPONENT="${2:?}"; shift 2;;
  --valid-seconds) VALID_SECONDS="${2:?}"; shift 2;;
  --approval) APPROVAL="${2:?}"; shift 2;;
  --approval-keyring) APPROVAL_KEYRING="${2:?}"; shift 2;;
  --approval-signer) APPROVAL_SIGNERS="${2:?}"; shift 2;;
  --evidence-signer) EVIDENCE_SIGNERS="${2:?}"; shift 2;;
  --dev-channel) DEV_CHANNEL=1; shift;;
  --rollback) ROLLBACK=1; shift;;
  -h|--help) sed -n '2,70p' "$0"; exit 0;;
  *) echo "$PROG: unknown arg $1" >&2; exit 2;;
esac; done

refuse() { echo "$PROG: REFUSED — $*. Nothing was published; the live repo (if any) is untouched." >&2; exit 8; }

[[ -n "$OUT" ]] || { echo "$PROG: --out is required" >&2; exit 2; }
if [[ "$ROLLBACK" -eq 1 ]]; then
  [[ -z "$POOL" && -z "$APPROVAL" && "$DEV_CHANNEL" -eq 0 ]] || {
    echo "$PROG: --rollback takes only --out (no --pool/--approval/--dev-channel)" >&2; exit 2; }
  [[ -d "$OUT" ]] || { echo "$PROG: --rollback: no repo at $OUT" >&2; exit 5; }
else
  [[ -n "$POOL" ]] || { echo "$PROG: --pool and --out are required" >&2; exit 2; }
  [[ -d "$POOL" ]] || { echo "$PROG: pool dir not found: $POOL" >&2; exit 3; }
  [[ "$VALID_SECONDS" =~ ^[0-9]+$ && "$VALID_SECONDS" -gt 0 ]] || {
    echo "$PROG: --valid-seconds must be a positive integer (bounded freshness window)" >&2; exit 2; }
  if [[ -n "$APPROVAL" && "$DEV_CHANNEL" -eq 1 ]]; then
    echo "$PROG: --approval and --dev-channel are mutually exclusive" >&2; exit 2
  fi
  if [[ -z "$APPROVAL" && "$DEV_CHANNEL" -eq 0 ]]; then
    refuse "no channel selected: the consumer channel requires --approval FILE (a signed candidate approval); unapproved bytes may only go to --dev-channel (suite 'dev')"
  fi
  if [[ "$DEV_CHANNEL" -eq 1 ]]; then
    if [[ "$SUITE_SET" -eq 1 && "$SUITE" != "dev" ]]; then
      refuse "--dev-channel publishes only to suite 'dev'; --suite '$SUITE' is a consumer suite"
    fi
    SUITE="dev"
  elif [[ "$SUITE" == "dev" ]]; then
    refuse "--approval targets the consumer channel; suite 'dev' is reserved for --dev-channel"
  fi
fi

# T3-13: absolutize paths BEFORE any cd. The approval keyring MUST be absolute:
# gpgv resolves a relative --keyring against the GnuPG home directory (not the
# cwd), which would silently verify against a different keyring file.
abs_file() { local d; d="$(cd "$(dirname "$1")" 2>/dev/null && pwd)" || return 1; printf '%s/%s' "$d" "$(basename "$1")"; }
[[ -z "$POOL" ]] || POOL="$(cd "$POOL" && pwd)"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
if [[ -n "$APPROVAL" ]]; then
  APPROVAL="$(abs_file "$APPROVAL")" || refuse "approval file not readable: $APPROVAL"
  [[ -z "$APPROVAL_KEYRING" ]] || APPROVAL_KEYRING="$(abs_file "$APPROVAL_KEYRING")" || refuse "approval keyring not readable: $APPROVAL_KEYRING"
fi

# OBT5-08: serialize the ENTIRE transaction (build -> sign -> promote -> retention,
# or rollback) with an interprocess lock, so a second publisher can never prune a
# candidate another publisher is about to promote or race a symlink flip. The
# lock lives under $OUT and is never pruned. OPENBOOK_APT_LOCK_WAIT=<seconds>
# makes a blocked invocation fail safely (exit 7) instead of waiting.
LOCKFILE="$OUT/.publish.lock"
exec 9>"$LOCKFILE"
_lock_wait="${OPENBOOK_APT_LOCK_WAIT:-}"
if [[ -n "$_lock_wait" ]]; then
  if ! flock -w "$_lock_wait" 9; then
    echo "$PROG: another publisher holds the lock ($LOCKFILE); refusing to run concurrently. The live repo is untouched." >&2
    exit 7
  fi
else
  flock 9
fi

command -v sha256sum >/dev/null 2>&1 || { echo "$PROG: sha256sum required" >&2; exit 4; }

# OBT4-10: Valid-Until is anchored to PUBLICATION time (now), not the build
# timestamp, and can be overridden (OPENBOOK_APT_PUBLISH_EPOCH) for testing.
PUBLISH_EPOCH="${OPENBOOK_APT_PUBLISH_EPOCH:-$(date -u +%s)}"
[[ "$PUBLISH_EPOCH" =~ ^[0-9]+$ ]] || { echo "$PROG: OPENBOOK_APT_PUBLISH_EPOCH must be an integer epoch" >&2; exit 2; }

rfc_to_epoch() { date -u -d "$1" +%s 2>/dev/null || echo ""; }

# Flip $OUT/<link> to a relative snapshot target with ONE atomic same-fs rename.
flip_link() {  # $1 = link path under $OUT, $2 = relative target
  local tmp="$1.$$.$RANDOM"
  ln -sfn "$2" "$tmp"
  if ! mv -T "$tmp" "$1"; then rm -f "$tmp"; return 1; fi
}

# ---------------------------------------------------------------------------
# --rollback: flip current back to the previous validated snapshot. No bytes are
# re-signed or re-published; the previous snapshot is served exactly as it was.
# ---------------------------------------------------------------------------
if [[ "$ROLLBACK" -eq 1 ]]; then
  [[ -L "$OUT/current" && -d "$OUT/current" ]] || { echo "$PROG: rollback: $OUT/current does not resolve; nothing to roll back from" >&2; exit 5; }
  [[ -L "$OUT/.previous" && -d "$OUT/.previous" ]] || { echo "$PROG: rollback: no previous validated snapshot ($OUT/.previous); NOT changing the live repo" >&2; exit 5; }
  prev_abs="$(readlink -f "$OUT/.previous")"; cur_abs="$(readlink -f "$OUT/current")"
  [[ "$prev_abs" != "$cur_abs" ]] || { echo "$PROG: rollback: previous and current are the same snapshot" >&2; exit 5; }
  # The target must still be a COMPLETE validated snapshot: one suite, signed
  # Release whose SHA256 entries match its Packages, and a Valid-Until that has
  # not passed (serving expired metadata would make every client fail closed).
  suites=("$prev_abs"/dists/*/); [[ ${#suites[@]} -eq 1 && -d "${suites[0]}" ]] || { echo "$PROG: rollback: previous snapshot must hold exactly one suite" >&2; exit 5; }
  rsuite="$(basename "${suites[0]}")"; rdist="$prev_abs/dists/$rsuite"
  for must in InRelease Release Release.gpg; do
    [[ -s "$rdist/$must" ]] || { echo "$PROG: rollback: previous snapshot incomplete ($must missing); NOT rolling back" >&2; exit 5; }
  done
  while read -r h _ idx; do
    [[ -n "$idx" ]] || continue
    got="$(sha256sum "$rdist/$idx" 2>/dev/null | awk '{print $1}')"
    [[ "$got" == "$h" ]] || { echo "$PROG: rollback: previous Release hash for $idx does not match on disk; NOT rolling back" >&2; exit 5; }
  done < <(awk '/^SHA256:/{f=1;next} /^[^ ]/{f=0} f' "$rdist/Release")
  vu="$(awk -F': ' '/^Valid-Until:/{print $2}' "$rdist/Release")"; vu_epoch="$(rfc_to_epoch "$vu")"
  [[ -n "$vu_epoch" && "$vu_epoch" -gt "$PUBLISH_EPOCH" ]] || {
    echo "$PROG: rollback: previous Release Valid-Until ('$vu') has passed; apt clients would reject it. Republish the older pool with a fresh signature instead. NOT rolling back." >&2; exit 5; }
  # Retain the pool objects of the snapshot being rolled back FROM inside the
  # target snapshot (hard-link, never overwrite): a client that already fetched
  # the newer, still-valid index must still be able to download its .deb. The
  # signed Release only covers the indexes, so adding pool objects cannot
  # invalidate the validated snapshot; existing objects are never replaced.
  if [[ -d "$cur_abs/pool" ]]; then
    while IFS= read -r -d '' obj; do
      rel="${obj#"$cur_abs"/pool/}"; dst="$prev_abs/pool/$rel"
      [[ -e "$dst" ]] && continue
      mkdir -p "$(dirname "$dst")"
      cp -al "$obj" "$dst" 2>/dev/null || cp -f "$obj" "$dst"
      chmod a+r "$dst" 2>/dev/null || true
    done < <(find "$cur_abs/pool" -type f -print0)
    find "$prev_abs/pool" -type d -exec chmod a+rx {} + 2>/dev/null || true
  fi
  flip_link "$OUT/current" ".snapshots/$(basename "$prev_abs")" || { echo "$PROG: rollback swap FAILED; live repo unchanged" >&2; exit 6; }
  flip_link "$OUT/.previous" ".snapshots/$(basename "$cur_abs")" || true   # rollback of the rollback stays possible
  got_inrel="$(readlink -f "$OUT/dists/$rsuite/InRelease" 2>/dev/null || true)"
  [[ "$got_inrel" == "$(readlink -f "$rdist/InRelease")" ]] || { echo "$PROG: post-rollback reachability check FAILED" >&2; exit 6; }
  echo "$PROG: ROLLED BACK $OUT to snapshot $(basename "$prev_abs") (suite=$rsuite); no bytes re-signed or re-published."
  exit 0
fi

# ---------------------------------------------------------------------------
# Publish path.
# ---------------------------------------------------------------------------
HAVE_FTP=0; HAVE_SCAN=0
command -v apt-ftparchive >/dev/null 2>&1 && HAVE_FTP=1
command -v dpkg-scanpackages >/dev/null 2>&1 && HAVE_SCAN=1
[[ "$HAVE_FTP" -eq 1 || "$HAVE_SCAN" -eq 1 ]] || {
  echo "$PROG: need apt-utils (apt-ftparchive) or dpkg-dev (dpkg-scanpackages)" >&2; exit 4; }
for tool in dpkg-deb dpkg; do
  command -v "$tool" >/dev/null 2>&1 || { echo "$PROG: $tool required (control-metadata selection + version ordering)" >&2; exit 4; }
done

# T3-13: require a deliberate reproducible timestamp (build time).
if [[ -z "${SOURCE_DATE_EPOCH:-}" || "${SOURCE_DATE_EPOCH}" == "0" ]]; then
  echo "$PROG: SOURCE_DATE_EPOCH must be set to a deliberate build timestamp (not 0)" >&2; exit 2
fi
DATE_RFC="$(date -u -d "@${SOURCE_DATE_EPOCH}" '+%a, %d %b %Y %H:%M:%S UTC')"
VALID_EPOCH=$(( PUBLISH_EPOCH + VALID_SECONDS ))
VALIDUNTIL_RFC="$(date -u -d "@${VALID_EPOCH}" '+%a, %d %b %Y %H:%M:%S UTC')"

ls "$POOL"/*.deb >/dev/null 2>&1 || { echo "$PROG: no .deb in pool: $POOL" >&2; exit 3; }

# One --out serves ONE suite: a publish replaces the whole snapshot, so publishing
# suite X over a repo serving suite Y would silently drop Y. This is also what
# keeps dev and consumer channels apart (a dev snapshot can never become stable).
if [[ -L "$OUT/current" && -d "$OUT/current/dists" ]]; then
  for d in "$OUT"/current/dists/*/; do
    [[ -d "$d" ]] || continue
    live="$(basename "$d")"
    [[ "$live" == "$SUITE" ]] || refuse "$OUT is serving suite '$live'; this publish targets '$SUITE' — one --out per suite"
  done
  if [[ -n "$APPROVAL" ]] && compgen -G "$OUT/current/dists/*/DEV-UNPROMOTABLE" >/dev/null; then
    refuse "$OUT holds a DEV-UNPROMOTABLE (--dev-channel) snapshot; it cannot be promoted to a consumer suite"
  fi
fi

# ---------------------------------------------------------------------------
# OB6-13: consumer-channel approval gate. Verified BEFORE any candidate is built.
# ---------------------------------------------------------------------------
APPROVAL_SHA256="" APPROVAL_VERSION=""
if [[ -n "$APPROVAL" ]]; then
  for tool in gpgv python3; do
    command -v "$tool" >/dev/null 2>&1 || { echo "$PROG: $tool required for approval verification" >&2; exit 4; }
  done
  [[ -x "$PIN_SIGNER" ]] || { echo "$PROG: $PIN_SIGNER missing/not executable" >&2; exit 4; }
  [[ -r "$APPROVAL" ]] || refuse "approval file not readable: $APPROVAL"
  [[ -r "$APPROVAL.asc" ]] || refuse "detached approval signature missing: $APPROVAL.asc"
  [[ -n "$APPROVAL_KEYRING" ]] || refuse "no approval keyring: pass --approval-keyring FILE or OPENBOOK_APPROVAL_KEYRING (an ISOLATED keyring holding only approved release keys)"
  [[ -r "$APPROVAL_KEYRING" ]] || refuse "approval keyring not readable: $APPROVAL_KEYRING"
  [[ -n "$APPROVAL_SIGNERS" ]] || refuse "no pinned approval signer: pass --approval-signer FPRS or OPENBOOK_APPROVAL_SIGNERS (full 40-hex fingerprints)"

  _atmp="$(mktemp -d "${TMPDIR:-/tmp}/openbook-approval.XXXXXX")"
  _status="$_atmp/status"
  # Never grep gpgv's human output: only status records are evaluated, and only
  # by pin-signer.sh (BADSIG/EXPSIG/EXPKEYSIG/REVKEYSIG/NO_PUBKEY, short ids and
  # multiple VALIDSIGs are refused there).
  gpgv --status-fd=3 --keyring "$APPROVAL_KEYRING" "$APPROVAL.asc" "$APPROVAL" 3>"$_status" >/dev/null 2>&1 || true
  if ! "$PIN_SIGNER" "$_status" "$APPROVAL_SIGNERS" >/dev/null; then
    rm -rf "$_atmp"; refuse "approval signature is not a valid signature by a pinned approval signer"
  fi
  # Schema + policy: exactly the shared candidate-approval contract (schema 1).
  if ! python3 - "$APPROVAL" "$HERE" "$GATES_POLICY" "$SCOPE_MANIFEST" "$POLICY_PINS" "$PUBLISH_EPOCH" "${EVIDENCE_SIGNERS:-}" >"$_atmp/fields" 2>"$_atmp/why" <<'PY'
import hashlib, json, re, sys
path, here, policy_path, scope_path, pins_path, now_epoch, allowed_evidence_signers = sys.argv[1:8]
sys.path.insert(0, here)
def fail(m):
    print(f"approval: {m}", file=sys.stderr); sys.exit(1)
try:
    with open(path, "rb") as fh:
        doc = json.loads(fh.read().decode("utf-8"))
except Exception as e:  # noqa: BLE001
    fail(f"not valid UTF-8 JSON: {e}")
if not isinstance(doc, dict): fail("top level must be an object")
if doc.get("approval_kind") != "openbook-candidate-approval": fail("approval_kind must be 'openbook-candidate-approval'")
if doc.get("schema_version") != 1: fail("schema_version must be 1")
c = doc.get("candidate")
if not isinstance(c, dict): fail("candidate must be an object")
archive, sha, ver = c.get("archive"), c.get("sha256"), c.get("version")
rev, bid = c.get("source_revision"), c.get("build_id")
if not isinstance(archive, str) or not archive or "/" in archive or archive in (".", ".."): fail("candidate.archive must be a bare basename")
if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha): fail("candidate.sha256 must be 64 lowercase hex")
if not isinstance(ver, str) or not re.fullmatch(r"[0-9][A-Za-z0-9.+~:-]*", ver): fail("candidate.version must be a Debian version string")
if not isinstance(rev, str) or not re.fullmatch(r"[0-9a-f]{7,40}", rev): fail("candidate.source_revision must be a git sha (7-40 hex)")
if not isinstance(bid, str) or not re.fullmatch(r"[0-9]{14}", bid): fail("candidate.build_id must be 14 digits")
ident = doc.get("signing_identity")
if not isinstance(ident, str) or not re.fullmatch(r"[0-9A-F]{40}", ident): fail("signing_identity must be a 40-hex uppercase fingerprint")
ts = doc.get("approved_utc")
if not isinstance(ts, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", ts): fail("approved_utc must be YYYY-MM-DDTHH:MM:SSZ")
# R3-02: an approval decided against inputs other than this checkout's reviewed policy, scope and pins
# (promote_candidate.py --dev-override-inputs) says so, and is never published.
if doc.get("promotable") is not True or doc.get("dev_override"):
    fail("approval is NON-PROMOTABLE (promotable != true, or it records a dev_override of the policy inputs); "
         "only an approval decided against the repository's own reviewed policy may enter the consumer channel")
if doc.get("classification") != "release":
    fail(f"classification is {doc.get('classification')!r}, not 'release'; only a release-classified candidate may enter the consumer channel")
gates = doc.get("mandatory_gates")
if not isinstance(gates, list) or not gates: fail("mandatory_gates must be a non-empty list")
kinds = {"unit", "fixture-integration", "installed-candidate", "native", "reproducibility", "signing"}
for i, g in enumerate(gates):
    if not isinstance(g, dict): fail(f"mandatory_gates[{i}] must be an object")
    gid = g.get("id")
    if not isinstance(gid, str) or not gid: fail(f"mandatory_gates[{i}].id missing")
    if g.get("status") != "PASS": fail(f"mandatory gate {gid!r} status is {g.get('status')!r}, not PASS")
    if g.get("kind") not in kinds: fail(f"mandatory gate {gid!r} kind {g.get('kind')!r} not recognised")
    if g.get("candidate_sha256") != sha: fail(f"mandatory gate {gid!r} ran against {g.get('candidate_sha256')!r}, not this candidate ({sha})")
# The approval must cover the FULL repository-pinned gate set. A non-empty list of
# PASS rows with any ids used to be enough, so a one-gate approval published.
import promote_candidate as pc
try:
    with open(policy_path, "rb") as fh: policy_bytes = fh.read()
    with open(scope_path, "rb") as fh: scope_bytes = fh.read()
    policy, scope = json.loads(policy_bytes), json.loads(scope_bytes)
except Exception as e:  # noqa: BLE001
    fail(f"cannot read the repository-pinned gate policy/scope: {e}")
try:
    with open(pins_path, encoding="utf-8") as fh: pins = json.load(fh)
except Exception as e:  # noqa: BLE001
    fail(f"cannot read release/policy-pins.json: {e}")
pp = pc.pin_problems(pins, hashlib.sha256(policy_bytes).hexdigest(), hashlib.sha256(scope_bytes).hexdigest())
if pp: fail("; ".join(pp))
bad = pc.policy_problems(policy)
if bad: fail("repository gate policy unusable: " + "; ".join(bad))
required = pc.required_gate_ids(policy, scope)
have = {g["id"]: g for g in gates}
missing = [r for r in required if r not in have]
if missing: fail("approval does not cover the full required gate set; missing: " + ", ".join(missing))
for r in required:
    allowed = (policy["gates"].get(r) or {}).get("allowed_kinds") or []
    if allowed and have[r].get("kind") not in allowed:
        fail(f"mandatory gate {r!r} satisfied by kind {have[r].get('kind')!r}; only {allowed} may satisfy it")
if doc.get("required_gate_ids") != required:
    fail("approval.required_gate_ids is not the repository-pinned set (it was decided against a different policy)")
if doc.get("policy_sha256") != hashlib.sha256(policy_bytes).hexdigest():
    fail("approval.policy_sha256 does not match the repository's release/mandatory-gates.json")
if doc.get("scope_manifest_sha256") != hashlib.sha256(scope_bytes).hexdigest():
    fail("approval.scope_manifest_sha256 does not match the repository's release/scope-manifest.json")
# R3-05: freshness and endorsement are re-checked AT PUBLICATION, not only at the decision. The
# window is the policy's own (freshness.evidence_max_age_seconds for the approval; the
# pin-currency window for the upstream-currency PASS the approval recorded).
import calendar, time
def utc_epoch(v, what):
    if not isinstance(v, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", v):
        fail(f"{what} is not a UTC timestamp, so it cannot be shown to be fresh")
    return calendar.timegm(time.strptime(v, "%Y-%m-%dT%H:%M:%SZ"))
fr = policy.get("freshness") or {}
now = int(now_epoch)
age = now - utc_epoch(ts, "approved_utc")
if age < -300: fail(f"approval is stamped {-age}s in the future")
if age > int(fr["evidence_max_age_seconds"]):
    fail(f"approval is {age}s old; the policy limit is {fr['evidence_max_age_seconds']}s (stale approval: promote again against fresh evidence)")
pc_age = now - utc_epoch(doc.get("pin_currency_checked_at"), "approval.pin_currency_checked_at")
if pc_age < -300: fail("approval's upstream pin-currency check is stamped in the future")
if pc_age > int(fr["pin_currency_max_age_seconds"]):
    fail(f"the upstream pin-currency PASS behind this approval is {pc_age}s old; the policy limit is "
         f"{fr['pin_currency_max_age_seconds']}s: a newer upstream stable may exist, re-run the currency check and promote again")
for k in ("pin_currency_sha256", "attestation_sha256", "policy_pins_sha256"):
    if not (isinstance(doc.get(k), str) and re.fullmatch(r"[0-9a-f]{64}", doc[k])):
        fail(f"approval.{k} is missing or not a sha256")
if doc["policy_pins_sha256"] != hashlib.sha256(open(pins_path, "rb").read()).hexdigest():
    fail("approval.policy_pins_sha256 is not the digest of this checkout's release/policy-pins.json")
ev = doc.get("evidence_sha256")
if not isinstance(ev, dict) or not ev or not all(isinstance(v, str) and re.fullmatch(r"[0-9a-f]{64}", v) for v in ev.values()):
    fail("approval.evidence_sha256 does not record the hash of the evidence documents it was decided from")
signers = doc.get("evidence_signers")
if not isinstance(signers, list) or not signers or not all(isinstance(x, str) and re.fullmatch(r"[0-9A-F]{40}", x) for x in signers):
    fail("approval.evidence_signers is empty or not full 40-hex fingerprints: the evidence it rests on was not endorsed")
if allowed_evidence_signers.strip():
    allow = {x.strip().upper() for x in allowed_evidence_signers.split(",") if x.strip()}
    stray = [x for x in signers if x not in allow]
    if stray:
        fail("approval rests on evidence endorsed by " + ", ".join(stray) + ", not in the pinned evidence-signer allowlist")
if archive.endswith(".deb"):
    for k in ("package_inventory_sha256", "deb_inventory_sha256"):
        if not (isinstance(doc.get(k), str) and re.fullmatch(r"[0-9a-f]{64}", doc[k])):
            fail(f"a .deb approval must record the signed {k} that bound its members (R3-01)")
print(sha); print(ver); print(ident); print(archive); print(len(gates))
PY
  then
    why="$(cat "$_atmp/why")"; rm -rf "$_atmp"; refuse "$why"
  fi
  { read -r APPROVAL_SHA256; read -r APPROVAL_VERSION; read -r _ident; read -r _archive; read -r _ngates; } <"$_atmp/fields"
  # signing_identity must be a PINNED identity and must be the key that signed.
  _pinned=0
  IFS=',' read -r -a _allow <<<"$APPROVAL_SIGNERS"
  for fp in "${_allow[@]}"; do
    fp="$(tr -d '[:space:]' <<<"$fp" | tr '[:lower:]' '[:upper:]')"
    [[ "$fp" == "$_ident" ]] && _pinned=1
  done
  [[ "$_pinned" -eq 1 ]] || { rm -rf "$_atmp"; refuse "approval.signing_identity $_ident is not in the pinned allowlist ($APPROVAL_SIGNERS)"; }
  if ! "$PIN_SIGNER" "$_status" "$_ident" >/dev/null; then
    rm -rf "$_atmp"; refuse "approval was not signed by its own signing_identity $_ident"
  fi
  rm -rf "$_atmp"
  # Pool binding: every .deb entering the consumer channel is the approved
  # candidate (sha256 + control Version) or is byte-identical to an object
  # already live in THIS repo (previously approved; retained for older indexes).
  _approved_in_pool=0
  for deb in "$POOL"/*.deb; do
    sha="$(sha256sum "$deb" | awk '{print $1}')"
    if [[ "$sha" == "$APPROVAL_SHA256" ]]; then
      dver="$(dpkg-deb -f "$deb" Version 2>/dev/null || true)"
      [[ "$dver" == "$APPROVAL_VERSION" ]] || refuse "$(basename "$deb") control Version '$dver' != approved candidate.version '$APPROVAL_VERSION'"
      _approved_in_pool=$((_approved_in_pool + 1)); continue
    fi
    live="$OUT/current/pool/$COMPONENT/$(basename "$deb")"
    if [[ -f "$live" && "$(sha256sum "$live" | awk '{print $1}')" == "$sha" ]]; then continue; fi
    refuse "$(basename "$deb") (sha256 $sha) is neither the approved candidate ($APPROVAL_SHA256) nor an object already live in $OUT"
  done
  [[ "$_approved_in_pool" -ge 1 ]] || refuse "the approved candidate ($APPROVAL_SHA256, $_archive) is not in --pool"
  echo "$PROG: approval verified: candidate $APPROVAL_SHA256 version $APPROVAL_VERSION, signer $_ident, $_ngates mandatory gate(s) PASS."
fi

# ---------------------------------------------------------------------------
# Build a COMPLETE candidate snapshot in a temp dir UNDER $OUT (same filesystem,
# so the final rename is atomic). The live tree is not touched until the very
# end, and only if the candidate is fully signed and valid.
# ---------------------------------------------------------------------------
SNAPDIR="$OUT/.snapshots"
mkdir -p "$SNAPDIR"
STAGE="$(mktemp -d "$SNAPDIR/.candidate.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT   # on any failure before promotion, drop ONLY our candidate

reldir="$COMPONENT/binary-$ARCH"
distrel="dists/$SUITE"
mkdir -p "$STAGE/$distrel/$reldir" "$STAGE/pool/$COMPONENT"

# OBT4-09 / OB6-05: RETAIN pool objects from the live and previous snapshots
# (hard-link forward) so a client still holding an earlier valid, signed index
# can fetch its .deb. Since every candidate inherits the whole live pool, the
# pool is the union of everything ever published here.
for src in "$OUT/current/pool" "$OUT/.previous/pool"; do
  [[ -d "$src" ]] || continue
  while IFS= read -r -d '' old; do
    rel="${old#"$src"/}"; dst="$STAGE/pool/$rel"
    [[ -e "$dst" ]] && continue
    mkdir -p "$(dirname "$dst")"
    cp -al "$old" "$dst" 2>/dev/null || cp -f "$old" "$dst"
  done < <(find "$src" -type f -print0)
done
# Add the input pool. A basename already live with DIFFERENT bytes is an
# immutability violation: the live object is never replaced (exit 9).
for deb in "$POOL"/*.deb; do
  dst="$STAGE/pool/$COMPONENT/$(basename "$deb")"
  if [[ -e "$dst" ]]; then
    if [[ "$(sha256sum "$deb" | awk '{print $1}')" != "$(sha256sum "$dst" | awk '{print $1}')" ]]; then
      echo "$PROG: IMMUTABILITY VIOLATION — $(basename "$deb") is already published with different bytes; a published version is never replaced. NOT publishing." >&2
      exit 9
    fi
    continue
  fi
  cp -f "$deb" "$dst"
done

# OBT5-06: select packages by PARSED CONTROL METADATA, not by the .deb filename
# (the packager emits `openbook-156.0-1-linux-x64.deb`, which the `--arch`
# filename filter of dpkg-scanpackages silently dropped). Each staged .deb must
# carry Package + Version and Architecture == $ARCH or all; others are pruned
# from the candidate. Records: pkg<TAB>arch<TAB>ver<TAB>sha256<TAB>relpath.
META="$(mktemp "$STAGE/.meta.XXXXXX")"
while IFS= read -r -d '' deb; do
  ctrl="$(dpkg-deb -f "$deb" Package Version Architecture 2>/dev/null || true)"
  pkg_f="$(printf '%s\n' "$ctrl" | awk -F': ' 'tolower($1)=="package"{print $2}')"
  ver_f="$(printf '%s\n' "$ctrl" | awk -F': ' 'tolower($1)=="version"{print $2}')"
  arch_f="$(printf '%s\n' "$ctrl" | awk -F': ' 'tolower($1)=="architecture"{print $2}')"
  if [[ -z "$pkg_f" || -z "$ver_f" ]]; then
    echo "$PROG: skipping $(basename "$deb"): missing Package/Version in control" >&2; rm -f "$deb"; continue
  fi
  if [[ "$arch_f" != "$ARCH" && "$arch_f" != "all" ]]; then
    echo "$PROG: skipping $(basename "$deb"): Architecture '$arch_f' != '$ARCH'/all" >&2; rm -f "$deb"; continue
  fi
  printf '%s\t%s\t%s\t%s\t%s\n' "$pkg_f" "$arch_f" "$ver_f" "$(sha256sum "$deb" | awk '{print $1}')" "${deb#"$STAGE"/}" >>"$META"
done < <(find "$STAGE/pool/$COMPONENT" -type f -name '*.deb' -print0)

# OB6-05: a (Package, Version, Architecture) maps to exactly ONE sha256 across
# the whole candidate pool (input + retained). Two different byte strings
# claiming the same version — however they are named — are refused.
if [[ -n "$(awk -F'\t' '{k=$1"\t"$2"\t"$3} seen[k] && seen[k]!=$4 {print k} {seen[k]=$4}' "$META")" ]]; then
  echo "$PROG: IMMUTABILITY VIOLATION — the same (Package, Version, Architecture) appears with different bytes:" >&2
  awk -F'\t' '{k=$1" "$3" "$2} seen[k] && seen[k]!=$4 {print "  " k ": " seen[k] " vs " $4 " (" $5 ")"} {seen[k]=$4}' "$META" >&2
  exit 9
fi

# OB6-05: NEWEST-ONLY index over the INPUT pool: for each (Package, Architecture)
# among the .debs in --pool, index exactly the newest Version (dpkg ordering).
# Retained objects that are not in --pool are kept on disk but never indexed.
INPUT_BASENAMES="$(cd "$POOL" && ls -- *.deb)"
INPUT_META="$(mktemp "$STAGE/.input.XXXXXX")"   # META rows whose object came from --pool
while IFS=$'\t' read -r pkg arch ver sha rel; do
  if grep -qxF -- "$(basename "$rel")" <<<"$INPUT_BASENAMES"; then
    printf '%s\t%s\t%s\t%s\t%s\n' "$pkg" "$arch" "$ver" "$sha" "$rel"
  fi
done <"$META" >"$INPUT_META"
WANT="$(mktemp "$STAGE/.want.XXXXXX")"    # pkg<TAB>arch<TAB>ver<TAB>sha<TAB>relpath (one per pkg/arch)
cut -f1,2 "$INPUT_META" | sort -u | while IFS=$'\t' read -r pkg arch; do
  best_line=""; best_ver=""
  while IFS=$'\t' read -r p a ver sha rel; do
    [[ "$p" == "$pkg" && "$a" == "$arch" ]] || continue
    if [[ -z "$best_ver" ]] || dpkg --compare-versions "$ver" gt "$best_ver"; then
      best_ver="$ver"; best_line="$p"$'\t'"$a"$'\t'"$ver"$'\t'"$sha"$'\t'"$rel"
    fi
  done <"$INPUT_META"
  printf '%s\n' "$best_line"
done >"$WANT"
WANT_N="$(grep -c . "$WANT" || true)"
[[ "$WANT_N" -gt 0 ]] || {
  echo "$PROG: no pool .deb matched Architecture '$ARCH'/all with valid control; NOT publishing." >&2; exit 3; }

# Index ONLY the selected objects: hard-link them into a scratch tree mirroring
# pool/ so the indexer (whichever is present) sees exactly one .deb per
# (Package, Architecture) and emits the client-relative Filename: pool/...
IDX="$STAGE/.index"; mkdir -p "$IDX/pool/$COMPONENT"
while IFS=$'\t' read -r _ _ _ _ rel; do
  cp -al "$STAGE/$rel" "$IDX/$rel" 2>/dev/null || cp -f "$STAGE/$rel" "$IDX/$rel"
done <"$WANT"
(
  cd "$IDX"
  if [[ "$HAVE_SCAN" -eq 1 ]]; then
    dpkg-scanpackages "pool/$COMPONENT" > "$STAGE/$distrel/$reldir/Packages"
  else
    apt-ftparchive packages "pool/$COMPONENT" > "$STAGE/$distrel/$reldir/Packages"
  fi
)
rm -rf "$IDX"
gzip -9nc "$STAGE/$distrel/$reldir/Packages" > "$STAGE/$distrel/$reldir/Packages.gz"

# Validate the index against the selection: exactly one stanza per (Package,
# Architecture), naming the newest version, whose Filename exists in the
# candidate pool with the recorded SHA256. Anything else is NOT published.
GOT="$(mktemp "$STAGE/.got.XXXXXX")"
awk -v RS='' -F'\n' '{
  p=""; a=""; v=""; s=""; f="";
  for (i=1;i<=NF;i++) { split($i, kv, ": ");
    if (kv[1]=="Package") p=kv[2]; else if (kv[1]=="Architecture") a=kv[2];
    else if (kv[1]=="Version") v=kv[2]; else if (kv[1]=="SHA256") s=kv[2]; else if (kv[1]=="Filename") f=kv[2]; }
  printf "%s\t%s\t%s\t%s\t%s\n", p, a, v, s, f }' "$STAGE/$distrel/$reldir/Packages" >"$GOT"
GOT_N="$(grep -c . "$GOT" || true)"
[[ "$GOT_N" -eq "$WANT_N" ]] || {
  echo "$PROG: Packages index has $GOT_N stanza(s) for $WANT_N (Package, Architecture) selection(s); NOT publishing." >&2; exit 5; }
while IFS=$'\t' read -r pkg arch ver sha rel; do
  n="$(awk -F'\t' -v p="$pkg" -v a="$arch" '$1==p && $2==a' "$GOT" | wc -l)"
  [[ "$n" -eq 1 ]] || { echo "$PROG: index has $n stanzas for $pkg/$arch (want exactly 1, newest-only); NOT publishing." >&2; exit 5; }
  line="$(awk -F'\t' -v p="$pkg" -v a="$arch" '$1==p && $2==a' "$GOT")"
  gver="$(cut -f3 <<<"$line")"; gsha="$(cut -f4 <<<"$line")"; gfile="$(cut -f5 <<<"$line")"
  [[ "$gver" == "$ver" ]] || { echo "$PROG: index names $pkg $gver but the newest input version is $ver; NOT publishing." >&2; exit 5; }
  [[ "$gfile" == "$rel" && -f "$STAGE/$gfile" ]] || { echo "$PROG: index Filename '$gfile' is not the selected pool object '$rel'; NOT publishing." >&2; exit 5; }
  [[ "$gsha" == "$sha" && "$gsha" == "$(sha256sum "$STAGE/$gfile" | awk '{print $1}')" ]] || {
    echo "$PROG: index SHA256 for $gfile does not match the pool object; NOT publishing." >&2; exit 5; }
  # OB6-13: on the consumer channel every stanza the index names must BE the
  # approved candidate (one candidate => one stanza). An already-live object
  # that outranks the candidate would otherwise be re-published under this
  # approval; a candidate that is not the newest is refused, not downgraded to.
  if [[ -n "$APPROVAL_SHA256" && "$sha" != "$APPROVAL_SHA256" ]]; then
    echo "$PROG: REFUSED — the index would name $pkg $ver ($sha), which is not the approved candidate ($APPROVAL_SHA256). Nothing was published." >&2; exit 8
  fi
done <"$WANT"
rm -f "$META" "$INPUT_META" "$WANT" "$GOT" 2>/dev/null || true

# --dev-channel: an operator-facing marker travels with the snapshot.
if [[ "$DEV_CHANNEL" -eq 1 ]]; then
  {
    echo "DEV-UNPROMOTABLE"
    echo "This snapshot was published with --dev-channel (suite 'dev') WITHOUT a signed candidate approval."
    echo "It must never be promoted to, or served as, a consumer suite; the consumer channel is published only via --approval."
    echo "published_epoch=$PUBLISH_EPOCH"
  } > "$STAGE/$distrel/DEV-UNPROMOTABLE"
fi

# Release WITH the SHA256 index-hash section (the chain apt verifies — T3-12)
# and a bounded Valid-Until (OBT4-10).
relfile="$STAGE/$distrel/Release"
{
  echo "Origin: OpenBook"
  echo "Label: OpenBook"
  echo "Suite: $SUITE"
  echo "Codename: $SUITE"
  echo "Components: $COMPONENT"
  echo "Architectures: $ARCH"
  echo "Date: $DATE_RFC"
  echo "Valid-Until: $VALIDUNTIL_RFC"
  echo "SHA256:"
  for idx in "$reldir/Packages" "$reldir/Packages.gz"; do
    sz=$(stat -c '%s' "$STAGE/$distrel/$idx")
    h=$(sha256sum "$STAGE/$distrel/$idx" | awk '{print $1}')
    printf ' %s %16d %s\n' "$h" "$sz" "$idx"
  done
} > "$relfile"

# OBT4-09: signing MUST succeed BEFORE promotion. No key => do not publish; the
# live repo (if any) is left fully intact.
if [[ -z "${OPENBOOK_APT_SIGN_KEY:-}" ]]; then
  echo "$PROG: BLOCKED — OPENBOOK_APT_SIGN_KEY unset; NOT publishing. The previously published repo (if any) is left untouched." >&2
  echo "$PROG: sign on maintainer hardware and re-run with OPENBOOK_APT_SIGN_KEY." >&2
  exit 5
fi
# OB6-05: `--default-key` is a PREFERENCE, not a requirement. When the named key
# is absent gpg prints "all values passed to '--default-key' ignored" and signs
# with WHATEVER secret key it can find, exit 0 — so a genuine signing failure
# looked like a successful publish, and a repo could go out signed by an
# unintended key (a stale/dev key left in GNUPGHOME) while the operator believed
# OPENBOOK_APT_SIGN_KEY was used. Fail closed instead:
#   1. resolve OPENBOOK_APT_SIGN_KEY to EXACTLY ONE secret key and its full
#      fingerprints (no match, or an ambiguous pattern => refuse, publish nothing);
#   2. sign with the MANDATORY --local-user (gpg exits nonzero if it cannot);
#   3. verify the signatures we just produced really are by that key, using
#      --status-fd records + pin-signer.sh. gpg's human-readable output is never
#      parsed: UIDs are attacker-controlled text.
[[ -x "$PIN_SIGNER" ]] || { echo "$PROG: $PIN_SIGNER missing/not executable; cannot verify the signer. NOT publishing." >&2; exit 4; }
_secl="$(gpg --batch --with-colons --list-secret-keys "$OPENBOOK_APT_SIGN_KEY" 2>/dev/null || true)"
_nsec="$(grep -c '^sec:' <<<"$_secl" || true)"
if [[ "${_nsec:-0}" -ne 1 ]]; then
  echo "$PROG: signing FAILED — OPENBOOK_APT_SIGN_KEY '$OPENBOOK_APT_SIGN_KEY' matches ${_nsec:-0} secret key(s) in GNUPGHOME (need exactly 1); NOT publishing. The previously published repo (if any) is left untouched." >&2
  exit 5
fi
SIGN_FPRS="$(awk -F: '$1=="fpr"{print $10}' <<<"$_secl" | tr '\n' ',' | sed 's/,$//')"
[[ -n "$SIGN_FPRS" ]] || { echo "$PROG: signing FAILED — cannot resolve a fingerprint for OPENBOOK_APT_SIGN_KEY; NOT publishing." >&2; exit 5; }
if ! gpg --local-user "$OPENBOOK_APT_SIGN_KEY" --batch --yes --clearsign -o "$STAGE/$distrel/InRelease" "$relfile" \
   || ! gpg --local-user "$OPENBOOK_APT_SIGN_KEY" --batch --yes -abs -o "$STAGE/$distrel/Release.gpg" "$relfile"; then
  echo "$PROG: signing FAILED; NOT publishing. The previously published repo (if any) is left untouched." >&2
  exit 5
fi
_sigchk="$(mktemp -d "${TMPDIR:-/tmp}/openbook-aptsig.XXXXXX")"
gpg --batch --status-fd=3 --verify "$STAGE/$distrel/Release.gpg" "$relfile" 3>"$_sigchk/detached" >/dev/null 2>&1 || true
gpg --batch --status-fd=3 --verify "$STAGE/$distrel/InRelease"              3>"$_sigchk/inline"   >/dev/null 2>&1 || true
for _which in detached inline; do
  if ! "$PIN_SIGNER" "$_sigchk/$_which" "$SIGN_FPRS" >/dev/null; then
    rm -rf "$_sigchk"
    echo "$PROG: signing FAILED — the $_which signature is not a valid signature by OPENBOOK_APT_SIGN_KEY ($SIGN_FPRS); NOT publishing. The previously published repo (if any) is left untouched." >&2
    exit 5
  fi
done
rm -rf "$_sigchk"
for must in "$distrel/InRelease" "$distrel/Release.gpg" "$distrel/Release" \
            "$distrel/$reldir/Packages" "$distrel/$reldir/Packages.gz"; do
  [[ -s "$STAGE/$must" ]] || {
    echo "$PROG: candidate snapshot incomplete ($must missing); NOT publishing." >&2; exit 5; }
done

# OBT5-07: normalize publication permissions so a DISTINCT serving/web-server
# account can traverse the tree and read the signed metadata (`mktemp -d` gives
# 0700). No private key material lives in the public tree, so opening read is
# safe. The parent chain ($OUT, $SNAPDIR) is made traversable too.
find "$STAGE" -type d -exec chmod a+rx {} + 2>/dev/null || true
find "$STAGE" -type f -exec chmod a+r  {} + 2>/dev/null || true
chmod a+rx "$OUT" "$SNAPDIR" 2>/dev/null || true

# ---------------------------------------------------------------------------
# ATOMIC PROMOTION (OBT4-09): rename the candidate to a stable snapshot name,
# then flip $OUT/current with ONE atomic same-fs rename. dists/ and pool/ are
# symlinks through current/, so the switch is observed all-or-nothing.
# ---------------------------------------------------------------------------
NEWSNAP="$SNAPDIR/snap-$PUBLISH_EPOCH-$$"
while [[ -e "$NEWSNAP" ]]; do NEWSNAP="${NEWSNAP}x"; done
mv "$STAGE" "$NEWSNAP"
trap 'rm -rf "$NEWSNAP"' EXIT   # if the flip fails, drop the un-referenced snapshot

PREV_SNAP=""
[[ -L "$OUT/current" ]] && PREV_SNAP="$(readlink "$OUT/current" || true)"

if ! flip_link "$OUT/current" ".snapshots/$(basename "$NEWSNAP")"; then
  echo "$PROG: atomic publication swap FAILED; NOT published. The previous repo is left serving." >&2
  exit 6
fi
trap - EXIT   # published; the new snapshot is now referenced and must survive.
# Record the immediately-previous validated snapshot for --rollback.
[[ -n "$PREV_SNAP" ]] && { flip_link "$OUT/.previous" ".snapshots/$(basename "$PREV_SNAP")" || true; }

# Stable client-facing paths as symlinks THROUGH current/. OBT5-09: a legacy
# REAL directory at the client path is atomically replaced (a bare `ln -sfn`
# would create a link INSIDE it and keep serving stale metadata).
publish_link() {  # $1 = client path under $OUT, $2 = relative symlink target
  local path="$1" target="$2" tmp aside
  if [[ -L "$path" ]]; then ln -sfn "$target" "$path"; return 0; fi
  if [[ -e "$path" ]]; then
    tmp="$path.migrate.$$.$RANDOM"; aside="$path.legacy.$$.$RANDOM"
    ln -sfn "$target" "$tmp"
    if ! mv -T "$path" "$aside" 2>/dev/null; then
      rm -f "$tmp"
      echo "$PROG: BLOCKED — cannot migrate legacy real directory at $path; refusing to alter it. The live repo is untouched." >&2
      return 1
    fi
    if ! mv -T "$tmp" "$path"; then
      mv -T "$aside" "$path" 2>/dev/null || true; rm -f "$tmp"
      echo "$PROG: BLOCKED — failed to install symlink at $path during legacy migration; restored the original. The live repo is untouched." >&2
      return 1
    fi
    rm -rf "$aside"; return 0
  fi
  ln -sfn "$target" "$path"
}
publish_link "$OUT/dists" "current/dists" || exit 6
publish_link "$OUT/pool"  "current/pool"  || exit 6

# OBT5-09: the CLIENT-FACING path must resolve to THIS candidate before success.
_want_inrel="$NEWSNAP/$distrel/InRelease"
_got_inrel="$OUT/dists/$SUITE/InRelease"
if [[ ! -e "$_got_inrel" ]] || [[ "$(readlink -f "$_got_inrel" 2>/dev/null)" != "$(readlink -f "$_want_inrel" 2>/dev/null)" ]]; then
  echo "$PROG: post-swap reachability check FAILED — $_got_inrel does not resolve to the new candidate's InRelease. NOT acknowledging success." >&2
  exit 6
fi

# Retention (OBT5-08): keep the current and immediately-previous snapshots
# (clients mid-fetch of the old index can still complete) and prune only OLDER
# published snapshots. Never a `.candidate.*` (another publisher's in-progress
# staging) and never anything `current`/`.previous` references. Pool objects
# from pruned snapshots survive because every candidate inherits the live pool.
KEEP=("$(basename "$NEWSNAP")")
[[ -n "$PREV_SNAP" ]] && KEEP+=("$(basename "$PREV_SNAP")")
for l in current .previous; do
  t="$(readlink "$OUT/$l" 2>/dev/null || true)"; [[ -n "$t" ]] && KEEP+=("$(basename "$t")")
done
for s in "$SNAPDIR"/snap-*; do
  [[ -e "$s" ]] || continue
  base="$(basename "$s")"; skip=0
  for k in "${KEEP[@]}"; do [[ "$base" == "$k" ]] && skip=1; done
  [[ "$skip" -eq 1 ]] && continue
  rm -rf "$s"
done

echo "$PROG: signed hash-bearing APT repo PUBLISHED to $OUT (suite=$SUITE, channel=$([[ "$DEV_CHANNEL" -eq 1 ]] && echo dev/UNPROMOTABLE || echo consumer/approved))."
echo "$PROG: Valid-Until=$VALIDUNTIL_RFC (window=${VALID_SECONDS}s from publication). Enroll the key under /etc/apt/keyrings on clients."
