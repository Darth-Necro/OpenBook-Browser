#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# REHEARSAL of the client-side APT enrollment steps in docs/INSTALL.md against a
# THROWAWAY key and a THROWAWAY placeholder package served from 127.0.0.1.
#
# What this proves: the command sequence (fingerprint check -> repository-scoped
# keyring -> deb822 source -> install -> origin check -> update -> clean removal)
# works on a Debian/Ubuntu apt. What it does NOT prove: anything about the real
# OpenBook endpoint, key or packages. Those do not exist yet (docs/UPDATE-CHANNEL.md,
# "Publication inputs still required"). It never uses a real signing key.
#
# DESTRUCTIVE to the host's apt configuration: run only in a disposable VM or
# container, as root, with OPENBOOK_DISPOSABLE_VM=1 (CLAUDE.md invariant 7).
set -euo pipefail

[[ "${OPENBOOK_DISPOSABLE_VM:-}" == 1 ]] || { echo "refusing: set OPENBOOK_DISPOSABLE_VM=1 (disposable VM/container only)" >&2; exit 2; }
[[ "$(id -u)" -eq 0 ]] || { echo "refusing: must run as root in the disposable system" >&2; exit 2; }
for t in apt-get dpkg-deb dpkg-scanpackages gpg python3; do command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 2; }; done

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
W="$(mktemp -d)"; PORT="${PORT:-18080}"; SRV=""
cleanup() { [[ -z "$SRV" ]] || kill "$SRV" 2>/dev/null || true; rm -rf "$W"; }
trap cleanup EXIT
export GNUPGHOME="$W/gnupg"; mkdir -m 700 "$GNUPGHOME"
pass=0; fail=0
ok()  { echo "  ok:   $*"; pass=$((pass+1)); }
bad() { echo "  FAIL: $*"; fail=$((fail+1)); }
chk() { local m="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$m"; else bad "$m"; fi; }

mkdeb() { # version
  local d="$W/pkg-$1"; mkdir -p "$d/DEBIAN" "$d/usr/share/doc/openbook"
  printf 'Package: openbook\nVersion: %s\nArchitecture: amd64\nMaintainer: Test <t@invalid>\nDescription: throwaway placeholder\n' "$1" > "$d/DEBIAN/control"
  echo "$1" > "$d/usr/share/doc/openbook/VERSION"
  dpkg-deb --root-owner-group -b "$d" "$W/pool/openbook_$1_amd64.deb" >/dev/null
}
publish() {
  SOURCE_DATE_EPOCH="$(date +%s)" OPENBOOK_APT_SIGN_KEY="$FPR" \
    "$ROOT/build/scripts/make-apt-repo.sh" --pool "$W/pool" --out "$W/repo" --dev-channel >/dev/null
}

mkdir -p "$W/pool"
gpg --batch --quiet --passphrase '' --quick-generate-key "OpenBook THROWAWAY rehearsal key <throwaway@invalid>" ed25519 sign never 2>/dev/null
FPR="$(gpg --list-secret-keys --with-colons | awk -F: '/^fpr/{print $10; exit}')"
gpg --armor --export "$FPR" > "$W/release-key.asc"
mkdeb 156.0-1; publish
(cd "$W/repo" && exec python3 -m http.server "$PORT" --bind 127.0.0.1 >/dev/null 2>&1) & SRV=$!
sleep 1

URL="http://127.0.0.1:$PORT"; KEYRING=/etc/apt/keyrings/openbook-rehearsal.gpg; SRCF=/etc/apt/sources.list.d/openbook-rehearsal.sources
echo "== 1. verify the fingerprint BEFORE trusting the key"
SHOWN="$(gpg --show-keys --with-colons "$W/release-key.asc" | awk -F: '/^fpr/{print $10; exit}')"
[[ "$SHOWN" == "$FPR" ]] && ok "downloaded key fingerprint equals the published one" || bad "fingerprint mismatch"
# Signed-By trusts EVERY key in the keyring, and the fingerprint above is only the first
# one: a file with a second, unchecked key would be trusted as fully as the verified one.
NPUB="$(gpg --show-keys --with-colons "$W/release-key.asc" | grep -c '^pub:' || true)"
[[ "$NPUB" == "1" ]] && ok "the key file contains exactly one key" || bad "the key file contains $NPUB keys, expected exactly 1"

echo "== 2. repository-scoped keyring + deb822 source (no apt-key, no trusted-keyring)"
install -d -m 0755 /etc/apt/keyrings
gpg --dearmor < "$W/release-key.asc" > "$KEYRING"; chmod 0644 "$KEYRING"
cat > "$SRCF" <<SRC
Types: deb
URIs: $URL
Suites: dev
Components: main
Architectures: amd64
Signed-By: $KEYRING
SRC
chk "apt-get update succeeds with the signed repository" apt-get update -o Dir::Etc::sourcelist=/dev/null -o Dir::Etc::sourceparts="$(dirname "$SRCF")" -o APT::Get::List-Cleanup=0
apt-get update 2>&1 | grep -q "127.0.0.1" && ok "repository was contacted" || bad "repository not contacted"

echo "== 3. install + origin"
chk "apt-get install openbook" apt-get install -y openbook
[[ "$(dpkg-query -W -f='${Version}' openbook)" == 156.0-1 ]] && ok "installed 156.0-1" || bad "wrong version installed"
apt-cache policy openbook | grep -q "$URL" && ok "apt-cache policy shows the repository as the package origin" || bad "origin not shown"

echo "== 4. update"
mkdeb 156.0-2; publish
chk "apt-get update sees new metadata" apt-get update
chk "apt-get install --only-upgrade openbook" apt-get install -y --only-upgrade openbook
[[ "$(dpkg-query -W -f='${Version}' openbook)" == 156.0-2 ]] && ok "upgraded to 156.0-2" || bad "upgrade did not apply"

echo "== 5. tampering is rejected (wrong key)"
GNUPGHOME2="$W/gnupg2"; mkdir -m 700 "$GNUPGHOME2"
GNUPGHOME="$GNUPGHOME2" gpg --batch --quiet --passphrase '' --quick-generate-key "Other THROWAWAY <o@invalid>" ed25519 sign never 2>/dev/null
GNUPGHOME="$GNUPGHOME2" gpg --export > "$W/other.gpg"
cp "$W/other.gpg" "$KEYRING"
if apt-get update 2>&1 | grep -qiE "NO_PUBKEY|not signed|signatures couldn't be verified|GPG error"; then ok "update fails visibly when the keyring does not match the signer"; else bad "mismatched key was accepted"; fi

echo "== 6. clean removal of the source"
rm -f "$SRCF" "$KEYRING"
chk "apt-get update after removal" apt-get update
apt-cache policy openbook | grep -q "$URL" && bad "repository still listed" || ok "repository no longer an origin"
[[ ! -e "$SRCF" && ! -e "$KEYRING" ]] && ok "source file and keyring removed" || bad "leftover files"
apt-get remove -y openbook >/dev/null 2>&1 && ok "package removed" || bad "package removal failed"

echo; echo "$pass passed, $fail failed"
[[ "$fail" -eq 0 ]]
