#!/usr/bin/env bash
set -euo pipefail

# Mozilla publishes release source tarballs and SHA256 manifests under:
# https://ftp.mozilla.org/pub/firefox/releases/<version>/
# This script verifies the signed SHA256 manifest, pins the signer fingerprint
# to a known Mozilla release-signing key, and verifies the source tarball
# checksum before extracting. It fails closed if any step cannot run.

# Resolve our own directory BEFORE any `cd` (BASH_SOURCE may be relative).
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
FIREFOX_VERSION="162.0.1"
# Mozilla "Software Releases" signing key — PINNED primary fingerprint.
# gpgv proves the manifest signature matches SOME key in the supplied keyring,
# but the keyring itself is operator/CI-supplied (an env-provided secret), so on
# its own that only means "signed by whatever key was installed". Pinning the
# fingerprint here means a swapped or compromised keyring cannot silently re-root
# source trust. Update ONLY for a documented Mozilla key rotation.
MOZ_RELEASE_KEY_FPR="14F26682D0916CDD81E37B6D61B7B526D98F0353"
BASE_URL="https://ftp.mozilla.org/pub/firefox/releases/${FIREFOX_VERSION}"
SOURCE_NAME="firefox-${FIREFOX_VERSION}.source.tar.xz"
DEST_DIR="${OPENBOOK_UPSTREAM_DIR:-$(pwd)/upstream}"
EXTRACT=1
REUSE_EXISTING=0

# Comma-separated list of accepted signer fingerprints (no spaces).
# Primary: Mozilla Software Releases <release@mozilla.com>, key 0x61B7B526D98F0353
# A documented key rotation may REPLACE the pin via OPENBOOK_EXPECTED_KEY_FPRS, but
# only together with --allow-key-rotation (alias --allow-key-pin-override): an ambient environment variable must
# never silently re-root source trust (an override used to be accepted and left no
# trace). The override is announced loudly and recorded next to the source.
DEFAULT_EXPECTED_KEY_FPRS="14F26682D0916CDD81E37B6D61B7B526D98F0353"
EXPECTED_KEY_FPRS="$DEFAULT_EXPECTED_KEY_FPRS"
ALLOW_PIN_OVERRIDE=0

usage() {
  cat <<USAGE
Usage: $0 [--dest DIR] [--no-extract] [--reuse-existing] [--allow-key-rotation]

  --reuse-existing  Do not re-download files already present in DEST (the
                    tarball, SHA256SUMS, SHA256SUMS.asc); they are still fully
                    signature- and checksum-verified. Idempotent re-runs on a
                    build host; never skips verification. The source is always
                    extracted into a FRESH directory; an existing
                    firefox-<version>/ must be byte-identical to it or the run is
                    refused (a planted or stale file never enters the tree).
  --allow-key-rotation (alias --allow-key-pin-override)
                    Required for OPENBOOK_EXPECTED_KEY_FPRS to take effect. Prints
                    a loud warning and records the override in DEST.

Environment:
  OPENBOOK_UPSTREAM_GPG_KEYRING  Required path to a GPG keyring containing
                                 Mozilla release signing keys.
  OPENBOOK_UPSTREAM_DIR          Default destination directory when --dest
                                 is omitted.
  OPENBOOK_EXPECTED_KEY_FPRS     Comma-separated fingerprint allowlist REPLACING the
                                 compiled-in Mozilla pin. Refused unless
                                 --allow-key-rotation (alias
                                 --allow-key-pin-override) is also given; record the
                                 rotation in docs/DECISIONS.md before a release.
USAGE
}

require_value() {
  # require_value FLAG REMAINING NEXT — fail with usage if no value follows FLAG.
  if [[ "$2" -lt 2 || "${3:-}" == --* ]]; then
    echo "Option $1 requires a value." >&2
    usage >&2
    exit 2
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dest)
      require_value "$1" "$#" "${2:-}"
      DEST_DIR="$2"
      shift 2
      ;;
    --no-extract)
      EXTRACT=0
      shift
      ;;
    --reuse-existing)
      REUSE_EXISTING=1
      shift
      ;;
    --allow-key-pin-override|--allow-key-rotation)
      ALLOW_PIN_OVERRIDE=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Required command not found: $1" >&2
    exit 127
  fi
}

if [[ -n "${OPENBOOK_EXPECTED_KEY_FPRS:-}" ]]; then
  if [[ "$ALLOW_PIN_OVERRIDE" -ne 1 ]]; then
    echo "OPENBOOK_EXPECTED_KEY_FPRS is set but --allow-key-rotation (alias --allow-key-pin-override) was not given." >&2
    echo "Refusing: the environment alone may not replace the pinned Mozilla release key." >&2
    exit 2
  fi
  EXPECTED_KEY_FPRS="$OPENBOOK_EXPECTED_KEY_FPRS"
  {
    echo "*****************************************************************"
    echo "* WARNING: the Mozilla signer PIN is OVERRIDDEN for this run.   *"
    echo "* Accepted signer(s): ${EXPECTED_KEY_FPRS}"
    echo "* Compiled-in pin   : ${DEFAULT_EXPECTED_KEY_FPRS}"
    echo "*****************************************************************"
  } >&2
elif [[ "$ALLOW_PIN_OVERRIDE" -eq 1 ]]; then
  echo "--allow-key-rotation given but OPENBOOK_EXPECTED_KEY_FPRS is empty; nothing to override (it requires the new fingerprint(s))." >&2
  exit 2
fi

require_cmd curl
require_cmd sha256sum
require_cmd gpgv
require_cmd awk
require_cmd sed
require_cmd python3
if [[ "$EXTRACT" -eq 1 ]]; then
  require_cmd tar
fi

if [[ -z "${OPENBOOK_UPSTREAM_GPG_KEYRING:-}" ]]; then
  echo "OPENBOOK_UPSTREAM_GPG_KEYRING is required for Mozilla manifest signature verification." >&2
  exit 3
fi
if [[ ! -r "$OPENBOOK_UPSTREAM_GPG_KEYRING" ]]; then
  echo "GPG keyring is not readable: $OPENBOOK_UPSTREAM_GPG_KEYRING" >&2
  exit 3
fi
# Resolve to an absolute path NOW: we `cd` into DEST_DIR below, where a
# relative path would dangle — or worse, a bare filename would be resolved by
# gpgv against ~/.gnupg, silently verifying with a DIFFERENT keyring than the
# one we just checked.
OPENBOOK_UPSTREAM_GPG_KEYRING="$(realpath -- "$OPENBOOK_UPSTREAM_GPG_KEYRING")" || {
  echo "Could not resolve keyring path." >&2
  exit 3
}

mkdir -p "$DEST_DIR"
cd "$DEST_DIR"
# A previous run's record must never vouch for this run's bytes: remove it first and write
# a new one only after every check below has passed.
rm -f -- "$DEST_DIR/.openbook-verified.json"
if [[ "$ALLOW_PIN_OVERRIDE" -eq 1 ]]; then
  {
    echo "signer pin overridden at $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "accepted=${EXPECTED_KEY_FPRS}"
    echo "compiled_in=${DEFAULT_EXPECTED_KEY_FPRS}"
  } > "$DEST_DIR/.openbook-key-pin-override"
fi

download() {
  local url="$1"
  local out="$2"
  if [[ "$REUSE_EXISTING" -eq 1 && -s "$out" ]]; then
    echo "Reusing existing ${out} (verification still runs)."
    return 0
  fi
  # --proto-redir '=https' pins redirects to HTTPS too (--proto only constrains
  # the initial URL); integrity is still enforced by GPG+SHA256, but this keeps
  # even the fetch off a downgraded transport.
  curl --fail --location --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 --retry-delay 2 --output "${out}.tmp" "$url"
  mv "${out}.tmp" "$out"
}

echo "Fetching Firefox ${FIREFOX_VERSION} source and signed checksum manifest."
download "${BASE_URL}/source/${SOURCE_NAME}" "$SOURCE_NAME"
download "${BASE_URL}/SHA256SUMS" SHA256SUMS
download "${BASE_URL}/SHA256SUMS.asc" SHA256SUMS.asc

# R3-11: verify, extract and record the SAME bytes. Everything below reads PRIVATE
# copies (0700 directory outside DEST_DIR); the downloaded files in DEST_DIR are
# kept for the operator but are never read again after the copy, so replacing them
# between verification and extraction (or recording) changes nothing.
PRIV="$(mktemp -d)"
chmod 700 "$PRIV"
cp -- "$SOURCE_NAME" SHA256SUMS SHA256SUMS.asc "$PRIV/"
echo "Verifying Mozilla SHA256 manifest signature and pinning signer fingerprint."
status_file="$(mktemp)"
trap 'rm -f "$status_file"; rm -rf "$PRIV"' EXIT
if ! gpgv --status-fd=3 --keyring "$OPENBOOK_UPSTREAM_GPG_KEYRING" "$PRIV/SHA256SUMS.asc" "$PRIV/SHA256SUMS" 3>"$status_file"; then
  echo "gpgv signature verification failed." >&2
  exit 5
fi
# Pin the signer from the STATUS RECORDS ONLY (never stdout/stderr text, which
# includes attacker-controlled UIDs). pin-signer.sh accepts a match on either
# the signing-key fingerprint or the PRIMARY-key fingerprint that gpg binds to
# it (VALIDSIG's last field): Mozilla signs with a rotating SIGNING SUBKEY, so
# pinning only the subkey fingerprint rejected a genuine 155.0.1 signature
# (subkey 827E…7AA3 of primary 14F2…0353) on 2026-09-15. Expired/revoked keys
# or signatures, short ids, and multiple/malformed VALIDSIG records are refused.
if ! pin_out="$("$SCRIPT_DIR/pin-signer.sh" "$status_file" "$EXPECTED_KEY_FPRS")"; then
  echo "Signer is not pinned to the expected Mozilla release key (${EXPECTED_KEY_FPRS})." >&2
  exit 5
fi
echo "$pin_out"

echo "Verifying source tarball checksum."
expected_line="$(awk -v path="source/${SOURCE_NAME}" '$2 == path { print $0 }' "$PRIV/SHA256SUMS")"
if [[ -z "$expected_line" ]]; then
  echo "No SHA256SUMS entry found for source/${SOURCE_NAME}" >&2
  exit 4
fi
printf '%s\n' "$expected_line" | sed "s#source/${SOURCE_NAME}#${SOURCE_NAME}#" | (cd "$PRIV" && sha256sum --check --strict)

# The chain record (build/scripts/source_chain.py): archive digest, SHA256SUMS hashes,
# signer fingerprints from the gpgv status records, pin state and the hash of the
# FRESHLY extracted tree. apply-patches.sh and build.sh consume it, and the build
# attestation embeds it, so the digest in the attestation is the one verified here
# and not a value taken from the environment. A stale record is removed first so a
# failed run can never leave an earlier run's record next to this run's tree.
RECORD_OUT="$DEST_DIR/.openbook-verified.json"
rm -f -- "$RECORD_OUT"
_pin_flag=0; [[ "$ALLOW_PIN_OVERRIDE" -eq 1 ]] && _pin_flag=1
write_record() {  # write_record EXTRACTED_TREE_DIR_OR_EMPTY
  python3 -I "$SCRIPT_DIR/source_chain.py" upstream-record --version "$FIREFOX_VERSION" \
    --archive "$PRIV/$SOURCE_NAME" --sums "$PRIV/SHA256SUMS" --sums-asc "$PRIV/SHA256SUMS.asc" --status-file "$status_file" \
    --accepted-pins "$EXPECTED_KEY_FPRS" --pin-overridden "$_pin_flag" \
    --extracted-tree "${1:-}" --tree-name "firefox-${FIREFOX_VERSION}" --out "$RECORD_OUT" || {
      echo "Could not write the upstream record." >&2; exit 6; }
}

extracted=""
if [[ "$EXTRACT" -eq 1 ]]; then
  echo "Extracting ${SOURCE_NAME} into a fresh directory."
  # Never extract over an existing tree: tar would leave every file already there
  # (planted, stale, or from another version) inside the "verified" source. Extract
  # into an empty scratch directory, then place it, or compare it with what exists.
  TREE_NAME="firefox-${FIREFOX_VERSION}"
  scratch="$(mktemp -d "${DEST_DIR%/}/.extract.XXXXXX")"
  trap 'rm -f "$status_file"; rm -rf "$scratch" "$PRIV"' EXIT
  tar --no-same-owner --no-same-permissions -C "$scratch" -xf "$PRIV/$SOURCE_NAME"
  mapfile -t _tops < <(find "$scratch" -mindepth 1 -maxdepth 1 -printf '%f\n')
  if [[ "${#_tops[@]}" -ne 1 || "${_tops[0]}" != "$TREE_NAME" ]]; then
    echo "Unexpected archive layout: expected exactly ${TREE_NAME}/, got: ${_tops[*]:-<nothing>}" >&2
    exit 6
  fi
  if [[ -e "$DEST_DIR/$TREE_NAME" || -L "$DEST_DIR/$TREE_NAME" ]]; then
    if [[ "$REUSE_EXISTING" -ne 1 ]]; then
      echo "Refusing: $DEST_DIR/$TREE_NAME already exists. Remove it, or pass --reuse-existing to have it verified against a fresh extraction." >&2
      exit 6
    fi
    if [[ -L "$DEST_DIR/$TREE_NAME" ]] || ! diff -r --no-dereference -q "$scratch/$TREE_NAME" "$DEST_DIR/$TREE_NAME" >/dev/null 2>&1; then
      echo "Refusing: the existing $DEST_DIR/$TREE_NAME differs from a fresh, verified extraction (planted, stale or modified files). Remove it and re-run." >&2
      diff -r --no-dereference -q "$scratch/$TREE_NAME" "$DEST_DIR/$TREE_NAME" 2>&1 | head -10 >&2 || true
      exit 6
    fi
    echo "Existing ${TREE_NAME}/ is identical to a fresh extraction; keeping it."
  else
    mv -- "$scratch/$TREE_NAME" "$DEST_DIR/$TREE_NAME"
  fi
  # Hash the tree as it sits on disk NOW (identical to the fresh extraction by
  # construction: moved from it, or diff -r equal to it). Written only after every
  # refusal above, so a refused run never leaves a record next to a tree.
  write_record "$DEST_DIR/$TREE_NAME"
fi

if [[ "$EXTRACT" -ne 1 ]]; then
  write_record ""
  echo "NOTE: --no-extract: the record carries no tree hash, so it cannot link a tree to this archive." >&2
fi
echo "Verified Firefox ${FIREFOX_VERSION} source in ${DEST_DIR} (record: ${RECORD_OUT})."
