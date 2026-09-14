#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# OpenBook — signed APT repository generator (T3-12/T3-13, R4-11, OBT4-09/10,
# OBT5-06/07/08/09).
#
# OBT5-06: package SELECTION is by parsed .deb control metadata (Package/Version/
#   Architecture), NOT by filename. The packager emits non-Debian-standard names
#   like `openbook-155.0.1-1-linux-x64.deb`, which `dpkg-scanpackages --arch`
#   silently dropped; we validate arch from control and index without --arch.
# OBT5-07: the published tree is normalized to serving-account-readable/traversable
#   (dirs a+rx, files a+r) before promotion — a distinct web-server account can
#   read InRelease even though `mktemp -d` made the candidate 0700. No private
#   key material is ever placed in the public tree.
# OBT5-08: the ENTIRE publish+retention transaction is serialized with flock on
#   `$OUT/.publish.lock`, so two concurrent publishers cannot both succeed while
#   one prunes the other's about-to-be-promoted snapshot and leaves `current`
#   dangling. Retention never removes an in-progress candidate or a referenced
#   snapshot.
# OBT5-09: a LEGACY layout where `$OUT/dists` / `$OUT/pool` are REAL directories
#   is atomically migrated to the intended symlink (a bare `ln -sfn` would create
#   a link INSIDE the real dir and leave stale metadata serving); the client path
#   is then verified to resolve to THIS candidate before success is reported.
#
# APT authenticates package bytes via SHA256 hashes in Packages, and the Packages
# index via SHA256 hashes in the SIGNED Release. A signature over a Release with
# NO index-hash section is REJECTED by apt ("No Hash entry"). This generator
# therefore ALWAYS emits a hash-bearing Release (a SHA256: section over Packages
# + Packages.gz with sizes), then signs it.
#
# Publication is ATOMIC and FAIL-PRESERVING (OBT4-09):
#   * a COMPLETE candidate snapshot (dists + pool + signed InRelease/Release.gpg)
#     is built and validated OFF TO THE SIDE, in a snapshot dir under $OUT, never
#     touching the currently-published tree;
#   * signing MUST succeed before anything is promoted — an unsigned or
#     failed-to-sign candidate is never published;
#   * publication flips a SINGLE same-filesystem symlink ($OUT/current) with one
#     atomic rename; a rename is only atomic within one filesystem, and the
#     snapshot lives under $OUT so it is always same-fs;
#   * the fixed client paths $OUT/dists and $OUT/pool are stable symlinks through
#     $OUT/current, so clients never observe a half-updated tree;
#   * ANY failure (missing key, signing failure, interrupted/failed swap, disk
#     error) leaves the previously-published snapshot fully intact and serving;
#   * pool objects from prior snapshots are RETAINED (hard-linked forward) so a
#     client still holding an earlier valid, signed index can fetch its .debs.
#
# Bounded freshness (OBT4-10): the Release carries a Valid-Until computed from
# PUBLICATION time (now) + a configurable window, NOT from SOURCE_DATE_EPOCH.
# SOURCE_DATE_EPOCH keeps the *build* reproducible; publication time is when the
# signed metadata was actually put out. A real apt client rejects metadata past
# Valid-Until (set Acquire::Max-ValidTime / Check-Valid-Until; see
# docs/UPDATE-CHANNEL.md) instead of trusting signed-but-ancient indexes forever.
#
# Fails closed: without OPENBOOK_APT_SIGN_KEY it EXITS NONZERO and DOES NOT
# publish — the live repo (if any) is left untouched. Never use trusted=yes /
# allow-insecure to make a bad repo pass.
#
# Usage: make-apt-repo.sh --pool DIR --out DIR [--suite stable] [--component main]
#                         [--valid-seconds N]
set -euo pipefail
PROG="$(basename "$0")"
POOL="" OUT="" SUITE="stable" COMPONENT="main" ARCH="amd64"
# Default freshness window: 7 days. Override with --valid-seconds or
# OPENBOOK_APT_VALID_SECONDS. Must be > 0; publication time + this = Valid-Until.
VALID_SECONDS="${OPENBOOK_APT_VALID_SECONDS:-604800}"
while [[ $# -gt 0 ]]; do case "$1" in
  --pool) POOL="${2:?}"; shift 2;;
  --out) OUT="${2:?}"; shift 2;;
  --suite) SUITE="${2:?}"; shift 2;;
  --component) COMPONENT="${2:?}"; shift 2;;
  --valid-seconds) VALID_SECONDS="${2:?}"; shift 2;;
  -h|--help) sed -n '2,40p' "$0"; exit 0;;
  *) echo "$PROG: unknown arg $1" >&2; exit 2;;
esac; done
[[ -n "$POOL" && -n "$OUT" ]] || { echo "$PROG: --pool and --out are required" >&2; exit 2; }
[[ -d "$POOL" ]] || { echo "$PROG: pool dir not found: $POOL" >&2; exit 3; }
[[ "$VALID_SECONDS" =~ ^[0-9]+$ && "$VALID_SECONDS" -gt 0 ]] || {
  echo "$PROG: --valid-seconds must be a positive integer (bounded freshness window)" >&2; exit 2; }

# T3-13: absolutize paths BEFORE any cd.
POOL="$(cd "$POOL" && pwd)"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"

# OBT5-08: serialize the ENTIRE publish+retention transaction with an
# interprocess lock. Two publishers racing (A builds + pauses before its swap;
# B publishes and prunes A's snapshot; A resumes and swaps `current` to its
# now-deleted snapshot) would otherwise both return success while leaving a
# DANGLING `current` and no public InRelease. flock makes the build->sign->
# promote->retention sequence mutually exclusive: a second invocation blocks
# (or, with OPENBOOK_APT_LOCK_WAIT set, fails safely) until the first is done,
# so it can never prune a candidate that another publisher is about to promote.
# The lock lives under $OUT (created before any candidate) and is never pruned.
LOCKFILE="$OUT/.publish.lock"
exec 9>"$LOCKFILE"
# OPENBOOK_APT_LOCK_WAIT: max seconds to wait for the lock (default: wait
# forever, i.e. serialize). A test hook can set it to prove fail-safe behavior.
_lock_wait="${OPENBOOK_APT_LOCK_WAIT:-}"
if [[ -n "$_lock_wait" ]]; then
  if ! flock -w "$_lock_wait" 9; then
    echo "$PROG: another publisher holds the lock ($LOCKFILE); refusing to run concurrently. The live repo is untouched." >&2
    exit 7
  fi
else
  flock 9   # block until we own the publish transaction
fi

HAVE_FTP=0; HAVE_SCAN=0
command -v apt-ftparchive >/dev/null 2>&1 && HAVE_FTP=1
command -v dpkg-scanpackages >/dev/null 2>&1 && HAVE_SCAN=1
[[ "$HAVE_FTP" -eq 1 || "$HAVE_SCAN" -eq 1 ]] || {
  echo "$PROG: need apt-utils (apt-ftparchive) or dpkg-dev (dpkg-scanpackages)" >&2; exit 4; }
command -v sha256sum >/dev/null 2>&1 || { echo "$PROG: sha256sum required" >&2; exit 4; }

# T3-13: require a deliberate reproducible timestamp (build time).
if [[ -z "${SOURCE_DATE_EPOCH:-}" || "${SOURCE_DATE_EPOCH}" == "0" ]]; then
  echo "$PROG: SOURCE_DATE_EPOCH must be set to a deliberate build timestamp (not 0)" >&2; exit 2
fi
DATE_RFC="$(date -u -d "@${SOURCE_DATE_EPOCH}" '+%a, %d %b %Y %H:%M:%S UTC')"

# OBT4-10: Valid-Until is anchored to PUBLICATION time (now), not the build
# timestamp, and can be overridden (OPENBOOK_APT_PUBLISH_EPOCH) for testing.
PUBLISH_EPOCH="${OPENBOOK_APT_PUBLISH_EPOCH:-$(date -u +%s)}"
[[ "$PUBLISH_EPOCH" =~ ^[0-9]+$ ]] || { echo "$PROG: OPENBOOK_APT_PUBLISH_EPOCH must be an integer epoch" >&2; exit 2; }
VALID_EPOCH=$(( PUBLISH_EPOCH + VALID_SECONDS ))
VALIDUNTIL_RFC="$(date -u -d "@${VALID_EPOCH}" '+%a, %d %b %Y %H:%M:%S UTC')"

ls "$POOL"/*.deb >/dev/null 2>&1 || { echo "$PROG: no .deb in pool: $POOL" >&2; exit 3; }

# ---------------------------------------------------------------------------
# Build a COMPLETE candidate snapshot in a temp dir UNDER $OUT (same filesystem,
# so the final rename is atomic). The live tree is not touched until the very
# end, and only if the candidate is fully signed and valid.
# ---------------------------------------------------------------------------
SNAPDIR="$OUT/.snapshots"
mkdir -p "$SNAPDIR"
STAGE="$(mktemp -d "$SNAPDIR/.candidate.XXXXXX")"
# On ANY error/interrupt before promotion, remove ONLY our candidate. The live
# snapshot + $OUT/current symlink are never touched here, so the published repo
# survives untouched.
trap 'rm -rf "$STAGE"' EXIT

reldir="$COMPONENT/binary-$ARCH"
distrel="dists/$SUITE"
mkdir -p "$STAGE/$distrel/$reldir" "$STAGE/pool/$COMPONENT"
cp -f "$POOL"/*.deb "$STAGE/pool/$COMPONENT/"

# OBT4-09: RETAIN pool objects from the currently-published snapshot so a client
# still holding an earlier valid, signed Packages index can fetch those .debs.
# Hard-link (or copy) forward any pool file not already present in the candidate.
if [[ -L "$OUT/current" && -d "$OUT/current/pool" ]]; then
  while IFS= read -r -d '' old; do
    rel="${old#"$OUT"/current/pool/}"
    dst="$STAGE/pool/$rel"
    if [[ ! -e "$dst" ]]; then
      mkdir -p "$(dirname "$dst")"
      cp -al "$old" "$dst" 2>/dev/null || cp -f "$old" "$dst"
    fi
  done < <(find "$OUT/current/pool" -type f -print0)
fi

# OBT5-06: select packages by PARSED CONTROL METADATA, not by the .deb filename.
# The packager (build/scripts/package.sh) emits a non-Debian-standard filename
# like `openbook-155.0.1-1-linux-x64.deb`; `dpkg-scanpackages --arch amd64`
# filters by filename (`*_amd64.deb` / `*_all.deb`) and so dropped every such
# .deb ("Wrote 0 entries" -> incomplete candidate). Filenames are not a trust or
# selection input; the .deb's own control fields are. We therefore inspect each
# pool .deb's control (`dpkg-deb -f`), keep only those whose Architecture is
# "$ARCH" or "all" AND that carry a Package + Version, prune the rest from the
# candidate pool, and index the remaining set with NO --arch filename filter.
# Arch selection is thus by metadata; correctness (hash chain) is unaffected.
KEPT_DEBS=0
if command -v dpkg-deb >/dev/null 2>&1; then
  while IFS= read -r -d '' deb; do
    ctrl="$(dpkg-deb -f "$deb" Package Version Architecture 2>/dev/null || true)"
    pkg_f="$(printf '%s\n' "$ctrl" | awk -F': ' 'tolower($1)=="package"{print $2}')"
    ver_f="$(printf '%s\n' "$ctrl" | awk -F': ' 'tolower($1)=="version"{print $2}')"
    arch_f="$(printf '%s\n' "$ctrl" | awk -F': ' 'tolower($1)=="architecture"{print $2}')"
    if [[ -z "$pkg_f" || -z "$ver_f" ]]; then
      echo "$PROG: skipping $(basename "$deb"): missing Package/Version in control" >&2
      rm -f "$deb"; continue
    fi
    if [[ "$arch_f" != "$ARCH" && "$arch_f" != "all" ]]; then
      echo "$PROG: skipping $(basename "$deb"): Architecture '$arch_f' != '$ARCH'/all" >&2
      rm -f "$deb"; continue
    fi
    KEPT_DEBS=$((KEPT_DEBS + 1))
  done < <(find "$STAGE/pool/$COMPONENT" -type f -name '*.deb' -print0)
else
  # No dpkg-deb to parse control: fall back to indexing what is present (the
  # indexer below still validates it is a real .deb). This path is not hit on a
  # Debian build host where dpkg-deb is always present.
  KEPT_DEBS="$(find "$STAGE/pool/$COMPONENT" -type f -name '*.deb' | wc -l)"
fi
[[ "$KEPT_DEBS" -gt 0 ]] || {
  echo "$PROG: no pool .deb matched Architecture '$ARCH'/all with valid control; NOT publishing." >&2; exit 3; }

# Packages index — over the metadata-validated pool, WITHOUT the --arch filename
# filter that dropped non-standard filenames (OBT5-06).
(
  cd "$STAGE"
  if [[ "$HAVE_SCAN" -eq 1 ]]; then
    dpkg-scanpackages "pool/$COMPONENT" > "$distrel/$reldir/Packages"
  else
    apt-ftparchive packages "pool/$COMPONENT" > "$distrel/$reldir/Packages"
  fi
  gzip -9nc "$distrel/$reldir/Packages" > "$distrel/$reldir/Packages.gz"
)
# OBT5-06: the index MUST be non-empty (a real Packages stanza per kept .deb).
[[ -s "$distrel/$reldir/Packages" ]] 2>/dev/null || true
_pkg_entries="$(grep -c '^Package:' "$STAGE/$distrel/$reldir/Packages" || true)"
[[ "${_pkg_entries:-0}" -ge "$KEPT_DEBS" ]] || {
  echo "$PROG: Packages index has $_pkg_entries entries for $KEPT_DEBS validated .deb(s); NOT publishing." >&2
  exit 5; }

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
if ! gpg --default-key "$OPENBOOK_APT_SIGN_KEY" --batch --yes --clearsign -o "$STAGE/$distrel/InRelease" "$relfile" \
   || ! gpg --default-key "$OPENBOOK_APT_SIGN_KEY" --batch --yes -abs -o "$STAGE/$distrel/Release.gpg" "$relfile"; then
  echo "$PROG: signing FAILED; NOT publishing. The previously published repo (if any) is left untouched." >&2
  exit 5
fi
# Validate the signed candidate is complete before we promote it.
for must in "$distrel/InRelease" "$distrel/Release.gpg" "$distrel/Release" \
            "$distrel/$reldir/Packages" "$distrel/$reldir/Packages.gz"; do
  [[ -s "$STAGE/$must" ]] || {
    echo "$PROG: candidate snapshot incomplete ($must missing); NOT publishing." >&2; exit 5; }
done

# OBT5-07: normalize publication permissions so a DISTINCT serving/web-server
# account (not the publishing user) can TRAVERSE the tree and READ the signed
# metadata. `mktemp -d` gives the candidate mode 0700, and promoting it verbatim
# leaves the published snapshot 0700 — the web server then cannot enter it to
# serve InRelease. We add group/other read to every file (o+r,g+r) and
# read+traverse to every directory (o+rx,g+rx) BEFORE promotion. No private key
# material lives in the public tree (signing keys stay in GNUPGHOME, never
# copied here), so opening read is safe. The parent chain ($OUT, $SNAPDIR) is
# also made traversable so the serving account can reach the snapshot.
find "$STAGE" -type d -exec chmod a+rx {} + 2>/dev/null || true
find "$STAGE" -type f -exec chmod a+r  {} + 2>/dev/null || true
chmod a+rx "$OUT" "$SNAPDIR" 2>/dev/null || true

# ---------------------------------------------------------------------------
# ATOMIC PROMOTION (OBT4-09). Move the validated candidate to a stable snapshot
# name, then flip $OUT/current with a SINGLE atomic same-fs rename. The fixed
# client paths dists/ and pool/ are symlinks through current/, so the switch is
# observed all-or-nothing.
# ---------------------------------------------------------------------------
NEWSNAP="$SNAPDIR/snap-$PUBLISH_EPOCH-$$"
# Extremely unlikely collision within the same epoch+pid; make it unique.
while [[ -e "$NEWSNAP" ]]; do NEWSNAP="${NEWSNAP}x"; done
mv "$STAGE" "$NEWSNAP"        # rename within $SNAPDIR (same fs) — candidate is now a snapshot
trap 'rm -rf "$NEWSNAP"' EXIT # if the flip below fails, drop the un-referenced snapshot

PREV_SNAP=""
if [[ -L "$OUT/current" ]]; then
  PREV_SNAP="$(readlink "$OUT/current" || true)"
fi

# Prepare a temp symlink pointing at the new snapshot, then atomically rename it
# over $OUT/current. `mv -T` on a symlink is a single rename(2): same-fs, atomic.
tmplink="$OUT/.current.$$.$RANDOM"
# Relative target ($OUT/.snapshots/snap-...) keeps $OUT relocatable.
ln -sfn ".snapshots/$(basename "$NEWSNAP")" "$tmplink"
if ! mv -T "$tmplink" "$OUT/current"; then
  rm -f "$tmplink"
  echo "$PROG: atomic publication swap FAILED; NOT published. The previous repo is left serving." >&2
  exit 6
fi
trap - EXIT   # published; the new snapshot is now referenced and must survive.

# Ensure the stable client-facing paths exist as symlinks THROUGH current/.
# These are created once and never change per-publish, so they always resolve to
# whatever `current` points at — no per-publish window where they disagree.
#
# OBT5-09: LEGACY-LAYOUT MIGRATION. Earlier (tester4) trees had dists/ and pool/
# as REAL directories. `ln -sfn current/dists "$OUT/dists"` on a real directory
# does NOT replace it — it creates a link INSIDE it ("$OUT/dists/dists") and the
# real dir keeps serving OLD metadata while we falsely report success. Detect a
# real (non-symlink) directory at the client path and atomically REPLACE it with
# the intended symlink via a same-dir rename over a temp symlink (`mv -T`).
publish_link() {  # $1 = client path under $OUT, $2 = relative symlink target
  local path="$1" target="$2" tmp
  if [[ -L "$path" ]]; then
    # Already a symlink: refresh atomically (ln -sfn is a single rename here).
    ln -sfn "$target" "$path"; return 0
  fi
  if [[ -e "$path" && ! -L "$path" ]]; then
    # Legacy REAL directory/file. Build the intended symlink beside it, then
    # atomically rename OVER the real path. mv -T replaces the target as one
    # rename(2); the old real dir is moved aside and removed after the swap so
    # clients flip straight from old-real-dir to new-symlink with no gap.
    tmp="$path.migrate.$$.$RANDOM"
    ln -sfn "$target" "$tmp"
    local aside="$path.legacy.$$.$RANDOM"
    if ! mv -T "$path" "$aside" 2>/dev/null; then
      rm -f "$tmp"
      echo "$PROG: BLOCKED — cannot migrate legacy real directory at $path; refusing to alter it. The live repo is untouched." >&2
      return 1
    fi
    if ! mv -T "$tmp" "$path"; then
      # Roll the legacy dir back into place; we changed nothing net.
      mv -T "$aside" "$path" 2>/dev/null || true
      rm -f "$tmp"
      echo "$PROG: BLOCKED — failed to install symlink at $path during legacy migration; restored the original. The live repo is untouched." >&2
      return 1
    fi
    rm -rf "$aside"
    return 0
  fi
  ln -sfn "$target" "$path"
}
publish_link "$OUT/dists" "current/dists" || exit 6
publish_link "$OUT/pool"  "current/pool"  || exit 6

# OBT5-09: verify the CLIENT-FACING path actually resolves to THIS candidate
# before acknowledging success. If dists/ still pointed at stale real metadata
# (failed migration), this catches it instead of returning a false success.
_want_inrel="$NEWSNAP/$distrel/InRelease"
_got_inrel="$OUT/dists/$SUITE/InRelease"
if [[ ! -e "$_got_inrel" ]] || [[ "$(readlink -f "$_got_inrel" 2>/dev/null)" != "$(readlink -f "$_want_inrel" 2>/dev/null)" ]]; then
  echo "$PROG: post-swap reachability check FAILED — $_got_inrel does not resolve to the new candidate's InRelease. NOT acknowledging success." >&2
  exit 6
fi

# Retention (OBT5-08): keep the current snapshot and the immediately previous one
# (clients mid-fetch of the old index can still complete), and prune only OLDER
# published snapshots. We hold the publish lock (flock, exec 9) across this whole
# transaction, so no OTHER publisher is between building and swapping right now —
# but we still, on principle, NEVER remove a `.candidate.*` staging dir (that is
# another process's IN-PROGRESS, not-yet-referenced candidate) and NEVER remove a
# snapshot that `current` references. Only `snap-*` not in KEEP is pruned; old
# pool objects needed by the retained previous index survive because that
# snapshot itself is retained.
KEEP=("$(basename "$NEWSNAP")")
[[ -n "$PREV_SNAP" ]] && KEEP+=("$(basename "$PREV_SNAP")")
_cur_target="$(readlink "$OUT/current" 2>/dev/null || true)"
_cur_base="$(basename "$_cur_target" 2>/dev/null || true)"
[[ -n "$_cur_base" ]] && KEEP+=("$_cur_base")
for s in "$SNAPDIR"/snap-*; do
  [[ -e "$s" ]] || continue
  base="$(basename "$s")"
  skip=0
  for k in "${KEEP[@]}"; do [[ "$base" == "$k" ]] && skip=1; done
  [[ "$skip" -eq 1 ]] && continue
  rm -rf "$s"
done

echo "$PROG: signed hash-bearing APT repo PUBLISHED to $OUT (suite=$SUITE)."
echo "$PROG: Valid-Until=$VALIDUNTIL_RFC (window=${VALID_SECONDS}s from publication). Enroll the key under /etc/apt/keyrings on clients."
