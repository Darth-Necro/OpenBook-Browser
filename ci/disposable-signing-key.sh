#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# OpenBook — a DISPOSABLE OpenPGP signing key for evidence-gathering CI runs.
#
# build/scripts/sign.sh never generates a key: a release is signed by the
# maintainer's key on maintainer hardware. The pipeline nevertheless refuses to
# package or accept an unsigned candidate, so a CI run that only wants to
# exercise the acceptance gates needs SOME key to stand in as "the approved
# key". This script makes one: unprotected, valid for one day, created in a
# fresh GnuPG home, and named so that nobody can mistake it for a release key.
# A candidate signed with it is NOT promotable — promotion needs the
# maintainer's key (docs/PROMOTION.md).
#
# Usage:
#   disposable-signing-key.sh --gnupg-home DIR --keyring-out FILE [--label TEXT]
#
#   --gnupg-home DIR    New, empty (or absent) directory for the private key.
#   --keyring-out FILE  Where to write the PUBLIC key as a binary keyring, the
#                       form gpgv / OPENBOOK_PROVENANCE_KEYRING expect.
#   --label TEXT        Extra text for the user ID (e.g. the CI run number).
#
# Prints the 40-hex fingerprint on stdout (and nothing else there).
# Exit: 0 ok; 2 usage; 3 the GnuPG home already holds keys; 4 gpg missing or failed.
set -euo pipefail

PROG="$(basename "$0")"
HOME_DIR="" RING_OUT="" LABEL=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --gnupg-home) [[ $# -ge 2 ]] || { echo "$PROG: --gnupg-home requires a value" >&2; exit 2; }; HOME_DIR="$2"; shift 2 ;;
    --keyring-out) [[ $# -ge 2 ]] || { echo "$PROG: --keyring-out requires a value" >&2; exit 2; }; RING_OUT="$2"; shift 2 ;;
    --label) [[ $# -ge 2 ]] || { echo "$PROG: --label requires a value" >&2; exit 2; }; LABEL="$2"; shift 2 ;;
    -h|--help) sed -n '3,25p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "$PROG: unknown argument: $1 (try -h)" >&2; exit 2 ;;
  esac
done
[[ -n "$HOME_DIR" && -n "$RING_OUT" ]] || { echo "$PROG: --gnupg-home and --keyring-out are required" >&2; exit 2; }
[[ "$LABEL" =~ ^[A-Za-z0-9\ ._#-]*$ ]] || { echo "$PROG: --label may contain only letters, digits, space and . _ # -" >&2; exit 2; }
command -v gpg >/dev/null 2>&1 || { echo "$PROG: gpg not found" >&2; exit 4; }

mkdir -p "$HOME_DIR"
chmod 700 "$HOME_DIR"
if [[ -n "$(find "$HOME_DIR" -mindepth 1 -print -quit)" ]]; then
  echo "$PROG: $HOME_DIR is not empty: refusing to add a disposable key to an existing GnuPG home" >&2
  exit 3
fi

UID_TEXT="OpenBook DISPOSABLE CI key${LABEL:+ ($LABEL)} - NOT a release key"
gpg --homedir "$HOME_DIR" --batch --quiet --pinentry-mode loopback --passphrase '' \
    --quick-generate-key "$UID_TEXT" ed25519 sign 1d >&2 \
  || { echo "$PROG: gpg could not generate the key" >&2; exit 4; }
FPR="$(gpg --homedir "$HOME_DIR" --batch --with-colons --list-secret-keys \
        | awk -F: '$1 == "fpr" { print $10; exit }')"
[[ "$FPR" =~ ^[0-9A-F]{40}$ ]] || { echo "$PROG: could not read the new key's fingerprint" >&2; exit 4; }
gpg --homedir "$HOME_DIR" --batch --export "$FPR" > "$RING_OUT" \
  || { echo "$PROG: could not export the public key" >&2; exit 4; }
[[ -s "$RING_OUT" ]] || { echo "$PROG: the exported keyring is empty" >&2; exit 4; }
echo "$PROG: generated $FPR (\"$UID_TEXT\"), valid 1 day; public keyring: $RING_OUT" >&2
echo "$FPR"
