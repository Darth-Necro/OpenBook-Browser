#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# OpenBook — signed APT repository generator (T3-12/T3-13, R4-11, OBT4-09/10).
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

# Packages index.
(
  cd "$STAGE"
  if [[ "$HAVE_SCAN" -eq 1 ]]; then
    dpkg-scanpackages --arch "$ARCH" "pool/$COMPONENT" > "$distrel/$reldir/Packages"
  else
    apt-ftparchive packages "pool/$COMPONENT" > "$distrel/$reldir/Packages"
  fi
  gzip -9nc "$distrel/$reldir/Packages" > "$distrel/$reldir/Packages.gz"
)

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
ln -sfn "current/dists" "$OUT/dists"
ln -sfn "current/pool"  "$OUT/pool"

# Retention: keep the current snapshot and the immediately previous one (clients
# mid-fetch of the old index can still complete). Prune older snapshots.
KEEP=("$(basename "$NEWSNAP")")
[[ -n "$PREV_SNAP" ]] && KEEP+=("$(basename "$PREV_SNAP")")
for s in "$SNAPDIR"/snap-* "$SNAPDIR"/.candidate.*; do
  [[ -e "$s" ]] || continue
  base="$(basename "$s")"
  skip=0
  for k in "${KEEP[@]}"; do [[ "$base" == "$k" ]] && skip=1; done
  [[ "$skip" -eq 1 ]] && continue
  rm -rf "$s"
done

echo "$PROG: signed hash-bearing APT repo PUBLISHED to $OUT (suite=$SUITE)."
echo "$PROG: Valid-Until=$VALIDUNTIL_RFC (window=${VALID_SECONDS}s from publication). Enroll the key under /etc/apt/keyrings on clients."
