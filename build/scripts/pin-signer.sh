#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# pin-signer.sh STATUS_FILE EXPECTED_FPRS
#
# Evaluate a gpgv/gpg `--status-fd` record file and decide whether the ONE
# signature it describes is valid AND made by a pinned key. Exit 0 only when:
#   * no error/failure record is present (BADSIG, ERRSIG, EXPSIG, EXPKEYSIG,
#     REVKEYSIG, KEYREVOKED, NO_PUBKEY, FAILURE) — expired/revoked keys and
#     signatures are REJECTED by policy;
#   * GOODSIG is present and exactly ONE VALIDSIG record exists;
#   * every EXPECTED fingerprint is a full 40-hex fingerprint (short ids and
#     partial matches are refused);
#   * the VALIDSIG's SIGNING-KEY fingerprint (field 3) OR its PRIMARY-KEY
#     fingerprint (the LAST field — gpg only emits it when the signing subkey
#     is bound to that primary) EXACTLY equals one expected fingerprint.
#
# Why the primary fingerprint matters: Mozilla (like most vendors) signs
# releases with a SIGNING SUBKEY that rotates; pinning only field 3 rejects
# every genuine signature made after a subkey rotation (observed on
# 2026-09-15 against Firefox 155.0.1: signing subkey 827E…7AA3, primary
# 14F2…0353). Pinning the primary is the stable identity; a subkey the vendor
# adds later still verifies, one an attacker adds to a DIFFERENT key does not.
#
# Never grep stdout/stderr text: UIDs are attacker-controlled and may contain
# the expected fingerprint as text; only status records are parsed.
#
# Exit: 0 pinned+valid; 5 rejected (reason on stderr); 2 usage.
set -euo pipefail

status_file="${1:-}"
expected="${2:-}"
if [[ -z "$status_file" || -z "$expected" || ! -r "$status_file" ]]; then
  echo "usage: pin-signer.sh STATUS_FILE EXPECTED_FPRS(comma-separated 40-hex)" >&2
  exit 2
fi

reject() { echo "pin-signer: REJECT: $*" >&2; exit 5; }

if grep -qE '^\[GNUPG:\] (BADSIG|ERRSIG|EXPSIG|EXPKEYSIG|REVKEYSIG|KEYREVOKED|NO_PUBKEY|FAILURE)( |$)' "$status_file"; then
  reject "error/expired/revoked/unknown-key status record present: $(grep -E '^\[GNUPG:\] (BADSIG|ERRSIG|EXPSIG|EXPKEYSIG|REVKEYSIG|KEYREVOKED|NO_PUBKEY|FAILURE)' "$status_file" | head -1)"
fi
grep -qE '^\[GNUPG:\] GOODSIG ' "$status_file" || reject "no GOODSIG record"
n_valid="$(grep -cE '^\[GNUPG:\] VALIDSIG ' "$status_file" || true)"
[[ "$n_valid" -eq 1 ]] || reject "expected exactly one VALIDSIG record, found ${n_valid}"

validsig="$(grep -E '^\[GNUPG:\] VALIDSIG ' "$status_file")"
sig_fpr="$(awk '{print toupper($3)}' <<<"$validsig")"
primary_fpr="$(awk '{print toupper($NF)}' <<<"$validsig")"
[[ "$sig_fpr" =~ ^[0-9A-F]{40}$ ]] || reject "malformed VALIDSIG signing fingerprint: '${sig_fpr}'"
[[ "$primary_fpr" =~ ^[0-9A-F]{40}$ ]] || reject "malformed VALIDSIG primary fingerprint: '${primary_fpr}'"

matched=""
IFS=',' read -r -a expected_arr <<<"$expected"
for fp in "${expected_arr[@]}"; do
  fp="$(tr -d '[:space:]' <<<"$fp" | tr '[:lower:]' '[:upper:]')"
  [[ -z "$fp" ]] && continue
  [[ "$fp" =~ ^[0-9A-F]{40}$ ]] || reject "expected fingerprint '${fp}' is not a full 40-hex fingerprint (short ids are refused)"
  if [[ "$fp" == "$sig_fpr" ]]; then matched="signing-key $fp"; break; fi
  if [[ "$fp" == "$primary_fpr" ]]; then matched="primary-key $fp (signing subkey $sig_fpr)"; break; fi
done
[[ -n "$matched" ]] || reject "signature by ${sig_fpr} (primary ${primary_fpr}) is not in the pinned allowlist (${expected})"
echo "pin-signer: pinned: ${matched}"
exit 0
