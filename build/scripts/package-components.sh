#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# OpenBook Browser — component artifact assembly (Build Plan §8/§9, ADR-0017).
#
# Produces the release artifacts this repository can build WITHOUT a Firefox
# build host, deterministically:
#
#   * openbook-<ext>-<version>.xpi            one per bundled extension, built
#                                             from manifest + pages + compiled
#                                             dist/ (requires `npm run build`
#                                             to have run — FAILS CLOSED if the
#                                             compiled output is missing).
#   * openbook-<host>-<version>-linux-x64     release native-host binaries
#     + org.openbook.<host>.json              (cargo build --release --locked)
#                                             with their native-messaging
#                                             manifests.
#   * openbook-settings-<version>.tar.xz      the settings overlay (patches/,
#                                             config/, branding/, mozconfigs,
#                                             build scripts) that turns a
#                                             verified upstream tree into
#                                             OpenBook — the LibreWolf-style
#                                             "settings" artifact.
#   * SHA256SUMS                              over everything above.
#
# Determinism: file timestamps are normalized to SOURCE_DATE_EPOCH (defaulting
# to the HEAD commit time), archive entries are sorted, and ownership is
# normalized — re-running on the same commit yields byte-identical archives.
#
# Signing is NOT done here (build/scripts/sign.sh, maintainer hardware only).
#
# Usage:
#   package-components.sh [--out DIR] [--skip-native] [--with-sbom]
#
#   --out DIR       Output directory (default: <repo>/dist/release). Created if
#                   absent; existing artifact files for this version are
#                   overwritten.
#   --skip-native   Skip the Rust native-host build (for hosts without cargo;
#                   a RELEASE run must not use this — the release workflow
#                   builds everything).
#   --with-sbom     Run ci/sbom.sh into the output directory before
#                   checksumming. STRICT: any SBOM warning (missing tool,
#                   skipped component) fails the run — a release SBOM must be
#                   complete (Build Plan §11).
#
# Exit codes: 0 success; 2 usage error; 3 missing prerequisite tool;
# 4 missing/unbuilt component (fail closed); 5 version metadata inconsistent;
# 6 incomplete SBOM under --with-sbom.

set -euo pipefail

PROG="$(basename "$0")"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/../.." >/dev/null 2>&1 && pwd)"

OUT_DIR="$REPO_ROOT/dist/release"
SKIP_NATIVE=0
WITH_SBOM=0

usage() {
  cat <<USAGE
$PROG — assemble OpenBook component release artifacts (deterministic).

Usage:
  $PROG [--out DIR] [--skip-native]
  $PROG -h | --help

Builds extension XPIs, linux-x64 native-host binaries + manifests, the
settings overlay tarball, and SHA256SUMS. Fails closed on any missing
prerequisite or unbuilt component. Signing is separate (sign.sh).
USAGE
}

die() {
  local code="$1"
  shift
  echo "$PROG: error: $*" >&2
  exit "$code"
}

info() { echo "$PROG: $*"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out)
      [[ $# -ge 2 ]] || die 2 "--out requires a directory argument"
      OUT_DIR="$2"
      shift 2
      ;;
    --skip-native)
      SKIP_NATIVE=1
      shift
      ;;
    --with-sbom)
      WITH_SBOM=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die 2 "unknown argument: $1 (try -h)"
      ;;
  esac
done

require_tool() {
  local tool="$1" hint="$2"
  command -v "$tool" >/dev/null 2>&1 || die 3 "required tool '$tool' not found. $hint"
}

require_tool python3 "Install Python 3.9+ (used for deterministic zip assembly)."
require_tool tar "Install GNU tar."
require_tool xz "Install xz-utils."
require_tool sha256sum "Install coreutils."

# --- version metadata (fail closed on drift) ---------------------------------

VERSION_FILE="$REPO_ROOT/VERSION"
[[ -f "$VERSION_FILE" ]] || die 5 "VERSION file not found at repo root"
VERSION="$(tr -d '[:space:]' < "$VERSION_FILE")"
[[ "$VERSION" =~ ^[0-9]+(\.[0-9]+)*-[0-9]+$ ]] \
  || die 5 "VERSION '$VERSION' does not match <firefox-version>-<openbook-build> (e.g. 145.0.2-1)"

UPSTREAM_PIN="$(sed -n 's/^FIREFOX_VERSION="\([^"]*\)".*/\1/p' "$REPO_ROOT/build/scripts/fetch-verify-upstream.sh" | head -1)"
[[ -n "$UPSTREAM_PIN" ]] || die 5 "could not read FIREFOX_VERSION pin from fetch-verify-upstream.sh"
[[ "${VERSION%-*}" == "$UPSTREAM_PIN" ]] \
  || die 5 "VERSION prefix '${VERSION%-*}' does not match the upstream pin '$UPSTREAM_PIN' — re-pin or fix VERSION (see docs/RELEASE-CHECKLIST.md §1)"

# Deterministic timestamp: explicit SOURCE_DATE_EPOCH wins; else HEAD commit time.
if [[ -z "${SOURCE_DATE_EPOCH:-}" ]]; then
  if command -v git >/dev/null 2>&1 && git -C "$REPO_ROOT" rev-parse --git-dir >/dev/null 2>&1; then
    SOURCE_DATE_EPOCH="$(git -C "$REPO_ROOT" log -1 --format=%ct)"
  else
    die 5 "SOURCE_DATE_EPOCH unset and no git history available — set it explicitly for a deterministic build"
  fi
fi
export SOURCE_DATE_EPOCH

mkdir -p "$OUT_DIR"
info "version=$VERSION upstream-pin=$UPSTREAM_PIN SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH"
info "writing artifacts to $OUT_DIR"

# --- shipping scope (release/scope-manifest.json is the source of truth) ------
# Assemble ONLY the components the preview scope includes. Excluded, experimental
# features (vault-ui, vault-host, vpn-helper) stay in the repo but are NOT built
# into the artifact — no dead XPI, native host, or SBOM entry ships (Gate A).
SCOPE_MANIFEST="$REPO_ROOT/release/scope-manifest.json"
[[ -f "$SCOPE_MANIFEST" ]] || die 5 "scope manifest not found: $SCOPE_MANIFEST (release/scope-manifest.json)"
# Emit ONE id per line for the requested kind, validating each component
# (reject empty ids and unknown kinds). Crucially: emit ZERO lines for an empty
# list — printing an empty string would give bash's mapfile one "" element and
# make an empty native scope look like a single nameless native host (T2-10:
# spurious Cargo requirement; T2-20: a bogus rust-.cdx.json SBOM requirement).
_scope_ids() {
  python3 - "$SCOPE_MANIFEST" "$1" <<'PY'
import json, sys
scope = json.load(open(sys.argv[1])); want = sys.argv[2]
KNOWN = {"browser", "config", "policy", "branding", "extension", "native-host"}
comps = scope["preview"]["components"]
for bucket in ("included", "excluded"):
    for c in comps.get(bucket, []):
        k = c.get("kind")
        if k not in KNOWN:
            sys.exit(f"scope manifest: unknown component kind {k!r}")
        if not c.get("id"):
            sys.exit("scope manifest: component with empty/missing id")
for c in comps["included"]:
    if c.get("kind") == want:
        print(c["id"])   # one per line; nothing emitted when there are none
PY
}
mapfile -t INCLUDED_EXTS < <(_scope_ids extension) || die 5 "scope manifest invalid (extensions)"
mapfile -t INCLUDED_NATIVE < <(_scope_ids native-host) || die 5 "scope manifest invalid (native-hosts)"
# Defensive: drop any empty element (belt-and-suspenders on the emit-zero rule).
_f=(); for x in "${INCLUDED_EXTS[@]}"; do [[ -n "$x" ]] && _f+=("$x"); done; INCLUDED_EXTS=("${_f[@]}")
_f=(); for x in "${INCLUDED_NATIVE[@]}"; do [[ -n "$x" ]] && _f+=("$x"); done; INCLUDED_NATIVE=("${_f[@]}")
[[ "${#INCLUDED_EXTS[@]}" -ge 1 ]] || die 5 "scope manifest lists no included extensions"
info "scope: extensions=[${INCLUDED_EXTS[*]}] native-hosts=[${INCLUDED_NATIVE[*]:-none}]"

# The EXACT set of artifacts this run intends to produce (T3-11). Only these are
# checksummed; any other file in the output dir is rejected. Nothing is globbed.
PRODUCED=()

contains() { local n="$1"; shift; local x; for x in "$@"; do [[ "$x" == "$n" ]] && return 0; done; return 1; }

# Reconcile the output directory to a CLEAN per-version artifact set (T2-13):
# delete any prior/superseded OpenBook artifacts, checksums, and SBOMs so a
# leftover (e.g. an old excluded vault-host binary) can never be re-checksummed
# into this release. We assemble only the exact intended allowlist below.
find "$OUT_DIR" -maxdepth 1 \( -type f -o -type l \) \
  \( -name 'openbook-*' -o -name 'SHA256SUMS*' -o -name '*.cdx.json' -o -name 'ASSET-MANIFEST' \) -delete 2>/dev/null || true

# --- extension XPIs (deterministic zip) --------------------------------------
# An XPI ships the manifest, the user-facing pages/styles, and the compiled
# dist/ JS the pages reference — never src/, tests, node_modules, or toolchain
# files. Built with python3 zipfile: sorted entries, fixed timestamps, fixed
# permissions, no "extra" fields — byte-identical across runs.

build_xpi() {
  # build_xpi NAME
  local name="$1"
  local ext_dir="$REPO_ROOT/extensions/$name"
  local out_xpi="$OUT_DIR/openbook-$name-$VERSION.xpi"

  [[ -f "$ext_dir/manifest.json" ]] || die 4 "extension '$name' has no manifest.json"
  [[ -d "$ext_dir/dist" ]] \
    || die 4 "extension '$name' is not built (no dist/): run 'npm --prefix extensions/$name ci && npm --prefix extensions/$name run build' first"

  python3 - "$ext_dir" "$out_xpi" "$SOURCE_DATE_EPOCH" <<'PY'
import os, sys, time, zipfile

ext_dir, out_xpi, epoch = sys.argv[1], sys.argv[2], int(sys.argv[3])
# zip format cannot store pre-1980 timestamps
zip_time = time.gmtime(max(epoch, 315532800))[:6]

entries = []
for root, dirs, files in os.walk(ext_dir):
    rel_root = os.path.relpath(root, ext_dir)
    # prune non-shipping trees
    dirs[:] = sorted(d for d in dirs if d not in ("node_modules", "src", ".git"))
    for f in files:
        rel = os.path.normpath(os.path.join(rel_root, f)).replace(os.sep, "/")
        if rel.startswith("./"):
            rel = rel[2:]
        if rel == ".":
            continue
        top = rel.split("/", 1)[0]
        if top in ("node_modules", "src"):
            continue
        # ship: manifest, pages, styles, compiled dist/ (without sourcemaps)
        ship = (
            rel == "manifest.json"
            or rel.endswith(".html")
            or rel.endswith(".css")
            or (rel.startswith("dist/") and rel.endswith(".js"))
        )
        if ship:
            entries.append(rel)

if "manifest.json" not in entries:
    sys.exit("manifest.json missing from ship set")
if not any(e.startswith("dist/") for e in entries):
    sys.exit("no compiled dist/*.js in ship set")

# T2-11: validate the manifest's declared ENTRYPOINTS actually ship — accepting
# "any dist/*.js" is not enough. Every page/script the manifest references must
# be present in the ship set, and every <script src>/<link href> those HTML
# pages reference must resolve too (basic dependency closure).
import json as _json, re as _re
shipset = set(entries)
man = _json.loads(open(os.path.join(ext_dir, "manifest.json"), encoding="utf-8").read())
refs = []
def _add(v):
    if isinstance(v, str): refs.append(v)
    elif isinstance(v, list):
        for x in v: _add(x)
bg = man.get("background", {})
_add(bg.get("page")); _add(bg.get("scripts"))
_add(man.get("sidebar_action", {}).get("default_panel"))
_add(man.get("options_ui", {}).get("page"))
_add((man.get("action") or man.get("browser_action") or {}).get("default_popup"))
for cs in man.get("content_scripts", []) or []:
    _add(cs.get("js")); _add(cs.get("css"))
for r in refs:
    r = r.lstrip("./")
    if not r: continue
    if r not in shipset:
        sys.exit(f"manifest entrypoint not in ship set: {r}")

# Closure over EVERY shipped HTML page (T3-10) — including dynamically-opened
# pages like welcome.html that the manifest does not reference. Each <script
# src>/<link href> must ship.
def _norm(base, ref):
    return os.path.normpath(os.path.join(base, ref)).replace(os.sep, "/")
html_pages = [e for e in shipset if e.endswith(".html")]
for page in html_pages:
    html = open(os.path.join(ext_dir, page), encoding="utf-8", errors="replace").read()
    base = os.path.dirname(page)
    for m in _re.finditer(r'(?:src|href)\s*=\s*["\']([^"\']+)["\']', html):
        ref = m.group(1)
        if ref.startswith(("http:", "https:", "data:", "#", "//")):
            continue
        norm = _norm(base, ref)
        if norm not in shipset:
            sys.exit(f"{page} references a resource that does not ship: {ref} -> {norm}")

# Recursive JavaScript module closure (T3-10 / OBT4-13). The previous
# single-line regex missed multiline named imports, template-literal (backtick)
# specifiers, and dynamic import() — so a module importing a MISSING file could
# pass. This uses a comment/string-aware scanner: it strips comments (without
# being fooled by "//" or "/*" inside strings), then detects EVERY import form
# (static from-imports across newlines, bare side-effect imports, and dynamic
# import()), including backtick specifiers. Rules:
#   * a relative specifier ("./x", "../x") MUST resolve to a shipped file;
#   * a bare/absolute/remote specifier is NOT a shipped module and — with no
#     declared import map — is REJECTED (unresolved dependency);
#   * a dynamic import() whose argument is not a single static string literal
#     (e.g. a template with ${…} or a variable) is REJECTED — its target cannot
#     be verified for closure.
def _strip_js_comments(src):
    out = []; i = 0; n = len(src); state = "code"; q = ""
    while i < n:
        c = src[i]; nxt = src[i + 1] if i + 1 < n else ""
        if state == "code":
            if c in "'\"`":
                state = "str"; q = c; out.append(c); i += 1
            elif c == "/" and nxt == "/":
                state = "line"; i += 2
            elif c == "/" and nxt == "*":
                state = "block"; i += 2
            else:
                out.append(c); i += 1
        elif state == "str":
            out.append(c)
            if c == "\\":
                if nxt:
                    out.append(nxt)
                i += 2; continue
            if c == q:
                state = "code"
            i += 1
        elif state == "line":
            if c == "\n":
                out.append(c); state = "code"
            i += 1
        else:  # block
            if c == "*" and nxt == "/":
                state = "code"; i += 2
            else:
                i += 1
    return "".join(out)

_FROM = _re.compile(r'\b(?:import|export)\b(?:(?!\bfrom\b)[^;])*?\bfrom\s*([\'"`])([^\'"`]+)\1', _re.S)
_BARE = _re.compile(r'\bimport\s*([\'"`])([^\'"`]+)\1')
_DYN = _re.compile(r'\bimport\s*\(\s*([^)]*?)\s*\)', _re.S)
_STATIC_ARG = _re.compile(r'^([\'"`])([^\'"`]+)\1$')

def _module_specs(src, js):
    """Yield every import specifier in a shipped module (comment-stripped)."""
    code = _strip_js_comments(src)
    specs = []
    for m in _FROM.finditer(code):
        specs.append(m.group(2))
    for m in _BARE.finditer(code):
        specs.append(m.group(2))
    for m in _DYN.finditer(code):
        arg = m.group(1).strip()
        sm = _STATIC_ARG.match(arg)
        if not sm:
            sys.exit(f"{js}: dynamic import() with a non-static specifier ({arg!r}) cannot be closure-checked — make it a static string or declare an import map")
        specs.append(sm.group(2))
    return specs

seen = set()
work = [e for e in shipset if e.startswith("dist/") and e.endswith(".js")]
while work:
    js = work.pop()
    if js in seen:
        continue
    seen.add(js)
    src = open(os.path.join(ext_dir, js), encoding="utf-8", errors="replace").read()
    base = os.path.dirname(js)
    for spec in _module_specs(src, js):
        if "${" in spec:
            sys.exit(f"{js}: import specifier with interpolation ({spec!r}) cannot be resolved for closure")
        if spec.startswith("./") or spec.startswith("../"):
            norm = _norm(base, spec)
            if norm not in shipset:
                sys.exit(f"{js} imports a module that does not ship: {spec} -> {norm}")
            work.append(norm)
        else:
            # bare / absolute / remote specifier: not a shipped module and no
            # import map is declared for these extensions — unresolved (OBT4-13).
            sys.exit(f"{js} imports an unresolved non-relative module {spec!r} (no shipped file and no declared import map)")

with zipfile.ZipFile(out_xpi, "w", zipfile.ZIP_DEFLATED) as zf:
    for rel in sorted(entries):
        with open(os.path.join(ext_dir, rel), "rb") as fh:
            data = fh.read()
        zi = zipfile.ZipInfo(rel, date_time=zip_time)
        zi.external_attr = 0o644 << 16
        zi.compress_type = zipfile.ZIP_DEFLATED
        # Pin create_system: ZipInfo defaults it to 0 on Windows and 3 elsewhere,
        # which would store a host-dependent byte and break byte-for-byte repro
        # across OSes (an independent rebuild on macOS/Windows would mismatch a
        # Linux release for otherwise-identical input). Fix it to 3 (Unix).
        zi.create_system = 3
        zf.writestr(zi, data)
print(f"  {os.path.basename(out_xpi)}: {len(entries)} files")
PY
  info "built $(basename "$out_xpi")"
  PRODUCED+=("$(basename "$out_xpi")")
}

for ext in "${INCLUDED_EXTS[@]}"; do
  build_xpi "$ext"
done

# --- native hosts (linux-x64 release binaries + manifests) -------------------

if [[ "${#INCLUDED_NATIVE[@]}" -eq 0 ]]; then
  info "scope includes no native hosts (vault-host/vpn-helper are excluded, experimental) — skipping native build"
elif [[ "$SKIP_NATIVE" -eq 1 ]]; then
  info "skipping native-host build (--skip-native); a release run must build them"
else
  require_tool cargo "Install the Rust toolchain (rustup) to build the native hosts."

  build_native() {
    # build_native CRATE_DIR BIN_NAME MANIFEST_NAME
    local crate="$1" bin="$2" manifest="$3"
    local crate_dir="$REPO_ROOT/native/$crate"
    [[ -f "$crate_dir/Cargo.toml" ]] || die 4 "native host '$crate' not found"
    info "cargo build --release --locked ($crate)"
    cargo build --release --locked --manifest-path "$crate_dir/Cargo.toml" \
      || die 4 "release build failed for '$crate'"
    local built="$crate_dir/target/release/$bin"
    [[ -f "$built" ]] || die 4 "expected release binary missing: $built"
    install -m 0755 "$built" "$OUT_DIR/openbook-$crate-$VERSION-linux-x64"
    # The source manifest uses "<INSTALL_PREFIX>" as a path placeholder. Replace
    # it with the standard installation prefix before shipping — a manifest with
    # a literal placeholder path cannot be registered by Firefox and produces a
    # non-functional native messaging host. Packagers (deb/rpm) that install to a
    # non-standard prefix must patch the path field after installation.
    # Standard Linux installation prefix: /usr/lib/openbook/
    sed "s|<INSTALL_PREFIX>/lib/openbook/|/usr/lib/openbook/|g" \
      "$crate_dir/manifests/$manifest" > "$OUT_DIR/$manifest"
    chmod 0644 "$OUT_DIR/$manifest"
    # Normalize mtimes so SHA256SUMS inputs are stable file content; the
    # binary itself is only bit-reproducible inside the pinned container
    # (tests/repro/), which is where the repro gate runs.
    touch -d "@$SOURCE_DATE_EPOCH" \
      "$OUT_DIR/openbook-$crate-$VERSION-linux-x64" "$OUT_DIR/$manifest"
    info "built openbook-$crate-$VERSION-linux-x64 (+ $manifest)"
    PRODUCED+=("openbook-$crate-$VERSION-linux-x64" "$manifest")
  }

  contains "vault-host" "${INCLUDED_NATIVE[@]}" \
    && build_native "vault-host" "openbook-vault-host" "org.openbook.vault_host.json"
  contains "vpn-helper" "${INCLUDED_NATIVE[@]}" \
    && build_native "vpn-helper" "openbook-vpn-helper" "org.openbook.vpn_helper.json"
fi

# --- settings overlay tarball -------------------------------------------------
# Everything needed to turn a verified upstream Firefox tree into OpenBook:
# the patch series, the AutoConfig/policy/distribution layer, branding, the
# mozconfigs, and the build scripts. Deterministic tar (sorted, owner 0:0,
# fixed mtime) piped through single-threaded xz.

OVERLAY="$OUT_DIR/openbook-settings-$VERSION.tar.xz"
info "assembling settings overlay -> $(basename "$OVERLAY")"
tar --sort=name \
    --owner=0 --group=0 --numeric-owner \
    --mtime="@$SOURCE_DATE_EPOCH" \
    --pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime \
    -C "$REPO_ROOT" \
    -cf - \
    VERSION \
    patches \
    config \
    branding \
    build/mozconfig \
    build/scripts \
    release \
    packaging \
  | xz -9 -T1 > "$OVERLAY"
touch -d "@$SOURCE_DATE_EPOCH" "$OVERLAY"
PRODUCED+=("$(basename "$OVERLAY")")

# --- SBOM (strict under --with-sbom) ------------------------------------------
# ci/sbom.sh degrades gracefully for dev environments; a release must not. Any
# WARN line means a component or tool was skipped — fail closed here so an
# incomplete SBOM can never ride into a release unnoticed.

if [[ "$WITH_SBOM" -eq 1 ]]; then
  info "generating release SBOM (strict)"
  sbom_log="$(mktemp)"
  "$REPO_ROOT/ci/sbom.sh" --out "$OUT_DIR" 2> "$sbom_log" || {
    cat "$sbom_log" >&2
    rm -f "$sbom_log"
    die 6 "ci/sbom.sh failed"
  }
  if grep -q 'WARN:' "$sbom_log"; then
    cat "$sbom_log" >&2
    rm -f "$sbom_log"
    die 6 "SBOM generation emitted warnings — a release SBOM must be complete (install the missing tools / build the missing components)"
  fi
  rm -f "$sbom_log"
  # Warnings aside, require the real CycloneDX outputs for the SHIPPED components
  # only (R4-12: scope SBOM claims to the actual artifact). Excluded, experimental
  # components (vault-*, vpn-helper) do not ship, so their SBOMs are not required.
  _req_sboms=()
  for e in "${INCLUDED_EXTS[@]}"; do _req_sboms+=("npm-$e"); done
  for n in "${INCLUDED_NATIVE[@]}"; do _req_sboms+=("rust-$n"); done
  for sbom in "${_req_sboms[@]}"; do
    [[ -f "$OUT_DIR/$sbom.cdx.json" ]] \
      || die 6 "missing CycloneDX SBOM '$sbom.cdx.json' (install cargo-cyclonedx / npm>=9 and re-run)"
  done
  for sbom in "${_req_sboms[@]}"; do PRODUCED+=("$sbom.cdx.json"); done
  touch -d "@$SOURCE_DATE_EPOCH" "$OUT_DIR"/*.cdx.json
fi

# --- checksums ----------------------------------------------------------------

info "writing SHA256SUMS"
# Reconcile the output dir to EXACTLY the intended produced set (T3-11 / OBT4-14).
# Enumerate EVERY entry (not just regular files): an unexpected symlink, dir, or
# special file must be rejected too — `find -type f` skipped symlinks, so a
# planted symlink survived, was picked up by the upload glob, and escaped the
# checksum. Now: any symlink or non-regular entry is fatal, and any regular file
# not in the intended allowlist is fatal.
declare -A _allow
for a in "${PRODUCED[@]}"; do _allow["$a"]=1; done
while IFS= read -r -d '' _f; do
  _b="$(basename "$_f")"
  [[ "$_b" == SHA256SUMS* || "$_b" == "ASSET-MANIFEST" ]] && continue
  if [[ -L "$_f" ]]; then
    die 6 "unexpected symlink in output dir (release artifacts must be regular files): $_b -> $(readlink "$_f")"
  fi
  [[ -f "$_f" ]] || die 6 "unexpected non-regular entry in output dir: $_b"
  [[ -n "${_allow[$_b]:-}" ]] || die 6 "unexpected artifact in output dir (not in the intended set): $_b"
done < <(find "$OUT_DIR" -mindepth 1 -maxdepth 1 -print0)
# Checksum ONLY the explicit produced set.
(
  cd "$OUT_DIR"
  printf '%s\n' "${PRODUCED[@]}" | LC_ALL=C sort | xargs -d '\n' sha256sum > SHA256SUMS
)
# Emit the explicit asset manifest the release upload consumes (OBT4-14): the
# publisher uploads exactly these names, never a filesystem glob that could pick
# up a planted or stale entry.
printf '%s\n' "${PRODUCED[@]}" | LC_ALL=C sort > "$OUT_DIR/ASSET-MANIFEST"

info "component assembly complete:"
sed 's/^/  /' "$OUT_DIR/SHA256SUMS"
info "next: sign on maintainer hardware (build/scripts/sign.sh), see docs/RELEASE-CHECKLIST.md §5."
