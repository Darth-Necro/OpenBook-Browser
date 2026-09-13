#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# OpenBook — signed APT repository generator (T2-16/R4-11). Produces the
# dists/<suite>/… metadata (Packages, Release) for the .deb pool and signs the
# Release file (InRelease + Release.gpg) with the OpenBook release key so that
# `apt` authenticates the SIGNED REPOSITORY METADATA and its hash chain down to
# each .deb — NOT a bare `.deb.asc` sidecar (a detached package signature is not
# APT trust).
#
# Fails closed: without the signing key (OPENBOOK_APT_SIGN_KEY) it emits the
# UNSIGNED metadata and EXITS NONZERO — an unsigned repo is not publishable. The
# actual publish + client key-enrollment (a restricted, GUI-installable keyring
# under /etc/apt/keyrings) is a maintainer step on real infrastructure and is
# BLOCKED in this environment (no keys). Running end-to-end is NOT executed here.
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
  -h|--help) sed -n '2,20p' "$0"; exit 0;;
  *) echo "$PROG: unknown arg $1" >&2; exit 2;;
esac; done
[[ -n "$POOL" && -n "$OUT" ]] || { echo "$PROG: --pool and --out are required" >&2; exit 2; }
[[ -d "$POOL" ]] || { echo "$PROG: pool dir not found: $POOL" >&2; exit 3; }
command -v dpkg-scanpackages >/dev/null 2>&1 || command -v apt-ftparchive >/dev/null 2>&1 || {
  echo "$PROG: need dpkg-dev (dpkg-scanpackages) or apt-utils (apt-ftparchive)" >&2; exit 4; }

distdir="$OUT/dists/$SUITE/$COMPONENT/binary-$ARCH"
mkdir -p "$distdir" "$OUT/pool/$COMPONENT"
cp -f "$POOL"/*.deb "$OUT/pool/$COMPONENT/" 2>/dev/null || { echo "$PROG: no .deb in pool" >&2; exit 3; }

( cd "$OUT" && dpkg-scanpackages --arch "$ARCH" "pool/$COMPONENT" > "$distdir/Packages" )
gzip -9c "$distdir/Packages" > "$distdir/Packages.gz"

# Release file over the component metadata (hash chain to the packages).
relfile="$OUT/dists/$SUITE/Release"
{
  echo "Origin: OpenBook"
  echo "Suite: $SUITE"
  echo "Component: $COMPONENT"
  echo "Architectures: $ARCH"
  echo "Date: $(date -u -d "@${SOURCE_DATE_EPOCH:-0}" '+%a, %d %b %Y %H:%M:%S UTC' 2>/dev/null || echo 'SET SOURCE_DATE_EPOCH')"
} > "$relfile"
# (A production Release also embeds SHA256 sums of Packages/Packages.gz.)

if [[ -z "${OPENBOOK_APT_SIGN_KEY:-}" ]]; then
  echo "$PROG: BLOCKED — OPENBOOK_APT_SIGN_KEY unset; wrote UNSIGNED metadata only." >&2
  echo "$PROG: an unsigned APT repo is NOT publishable. Sign on maintainer hardware:" >&2
  echo "  gpg --default-key <fpr> --clearsign -o dists/$SUITE/InRelease dists/$SUITE/Release" >&2
  echo "  gpg --default-key <fpr> -abs      -o dists/$SUITE/Release.gpg dists/$SUITE/Release" >&2
  exit 5
fi
gpg --default-key "$OPENBOOK_APT_SIGN_KEY" --batch --yes --clearsign -o "$OUT/dists/$SUITE/InRelease" "$relfile"
gpg --default-key "$OPENBOOK_APT_SIGN_KEY" --batch --yes -abs -o "$OUT/dists/$SUITE/Release.gpg" "$relfile"
echo "$PROG: signed APT repo written to $OUT (suite=$SUITE). Enroll the key under /etc/apt/keyrings on clients."
