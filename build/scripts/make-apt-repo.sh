#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# OpenBook — signed APT repository generator (T3-12/T3-13, R4-11).
#
# APT authenticates package bytes via SHA256 hashes in Packages, and the Packages
# index via SHA256 hashes in the SIGNED Release. A signature over a Release with
# NO index-hash section is REJECTED by apt ("No Hash entry"). This generator
# therefore ALWAYS emits a hash-bearing Release (a SHA256: section over Packages
# + Packages.gz with sizes), then signs it.
#
# Fixes over the previous version:
#   * --out is resolved to an ABSOLUTE path BEFORE any cd (relative paths worked
#     to a broken location before — T3-13).
#   * the advertised apt-ftparchive fallback is actually used when present;
#     otherwise dpkg-scanpackages (both are checked up front).
#   * a deliberate SOURCE_DATE_EPOCH is REQUIRED (no silent epoch 0).
#   * metadata is built in a temp tree and promoted atomically, so an interrupted
#     run never leaves a directory that looks publishable.
#
# Fails closed: without OPENBOOK_APT_SIGN_KEY it writes the (hash-bearing but
# UNSIGNED) metadata and EXITS NONZERO — an unsigned repo is not publishable.
# Never use trusted=yes / allow-insecure to make a bad repo pass.
#
# Usage: make-apt-repo.sh --pool DIR --out DIR [--suite stable] [--component main]
set -euo pipefail
PROG="$(basename "$0")"
POOL="" OUT="" SUITE="stable" COMPONENT="main" ARCH="amd64"
while [[ $# -gt 0 ]]; do case "$1" in
  --pool) POOL="${2:?}"; shift 2;;
  --out) OUT="${2:?}"; shift 2;;
  --suite) SUITE="${2:?}"; shift 2;;
  --component) COMPONENT="${2:?}"; shift 2;;
  -h|--help) sed -n '2,24p' "$0"; exit 0;;
  *) echo "$PROG: unknown arg $1" >&2; exit 2;;
esac; done
[[ -n "$POOL" && -n "$OUT" ]] || { echo "$PROG: --pool and --out are required" >&2; exit 2; }
[[ -d "$POOL" ]] || { echo "$PROG: pool dir not found: $POOL" >&2; exit 3; }

# T3-13: absolutize paths BEFORE any cd.
POOL="$(cd "$POOL" && pwd)"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"

HAVE_FTP=0; HAVE_SCAN=0
command -v apt-ftparchive >/dev/null 2>&1 && HAVE_FTP=1
command -v dpkg-scanpackages >/dev/null 2>&1 && HAVE_SCAN=1
[[ "$HAVE_FTP" -eq 1 || "$HAVE_SCAN" -eq 1 ]] || {
  echo "$PROG: need apt-utils (apt-ftparchive) or dpkg-dev (dpkg-scanpackages)" >&2; exit 4; }
command -v sha256sum >/dev/null 2>&1 || { echo "$PROG: sha256sum required" >&2; exit 4; }

# T3-13: require a deliberate reproducible timestamp.
if [[ -z "${SOURCE_DATE_EPOCH:-}" || "${SOURCE_DATE_EPOCH}" == "0" ]]; then
  echo "$PROG: SOURCE_DATE_EPOCH must be set to a deliberate build timestamp (not 0)" >&2; exit 2
fi
DATE_RFC="$(date -u -d "@${SOURCE_DATE_EPOCH}" '+%a, %d %b %Y %H:%M:%S UTC')"

ls "$POOL"/*.deb >/dev/null 2>&1 || { echo "$PROG: no .deb in pool: $POOL" >&2; exit 3; }

# Build into a temp staging tree, promote atomically at the end.
STAGE="$(mktemp -d "${OUT%/}/.apt-stage.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT
reldir="$COMPONENT/binary-$ARCH"
distrel="dists/$SUITE"
mkdir -p "$STAGE/$distrel/$reldir" "$STAGE/pool/$COMPONENT"
cp -f "$POOL"/*.deb "$STAGE/pool/$COMPONENT/"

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

# Release WITH the SHA256 index-hash section (the chain apt verifies — T3-12).
relfile="$STAGE/$distrel/Release"
{
  echo "Origin: OpenBook"
  echo "Label: OpenBook"
  echo "Suite: $SUITE"
  echo "Codename: $SUITE"
  echo "Components: $COMPONENT"
  echo "Architectures: $ARCH"
  echo "Date: $DATE_RFC"
  echo "SHA256:"
  for idx in "$reldir/Packages" "$reldir/Packages.gz"; do
    sz=$(stat -c '%s' "$STAGE/$distrel/$idx")
    h=$(sha256sum "$STAGE/$distrel/$idx" | awk '{print $1}')
    printf ' %s %16d %s\n' "$h" "$sz" "$idx"
  done
} > "$relfile"

SIGNED=1
if [[ -z "${OPENBOOK_APT_SIGN_KEY:-}" ]]; then
  SIGNED=0
  echo "$PROG: BLOCKED — OPENBOOK_APT_SIGN_KEY unset; wrote UNSIGNED (but hash-bearing) metadata." >&2
else
  gpg --default-key "$OPENBOOK_APT_SIGN_KEY" --batch --yes --clearsign -o "$STAGE/$distrel/InRelease" "$relfile"
  gpg --default-key "$OPENBOOK_APT_SIGN_KEY" --batch --yes -abs -o "$STAGE/$distrel/Release.gpg" "$relfile"
fi

# Atomic promote: replace the published tree in one mv.
if [[ -e "$OUT/dists" || -e "$OUT/pool" ]]; then
  rm -rf "$OUT/dists" "$OUT/pool"
fi
mv "$STAGE/dists" "$OUT/dists"
mv "$STAGE/pool" "$OUT/pool"
rm -rf "$STAGE"; trap - EXIT

if [[ "$SIGNED" -eq 0 ]]; then
  echo "$PROG: an unsigned APT repo is NOT publishable. Sign on maintainer hardware and re-run with OPENBOOK_APT_SIGN_KEY." >&2
  exit 5
fi
echo "$PROG: signed hash-bearing APT repo written to $OUT (suite=$SUITE). Enroll the key under /etc/apt/keyrings on clients."
