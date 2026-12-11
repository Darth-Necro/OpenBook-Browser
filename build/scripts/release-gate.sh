#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# OpenBook — the COMPONENT gate (T2-20, OB6-07).
#
# This runs every offline regression over the OpenBook LAYER (patches, settings,
# branding, the two shipping extensions, packaging and release scripting). It is
# ONE of TWO commands; see docs/BUILD.md:
#
#   1. build/scripts/release-gate.sh          <- this script: COMPONENT GATES
#   2. build/scripts/candidate-acceptance.sh  <- a built, INSTALLED browser
#
# It is deliberately NOT called a "release gate": passing here says the layer's
# sources and packaging logic are consistent, NOT that a browser was built,
# installed, launched, or observed making zero unexpected connections. Those are
# command 2 and they are BLOCKED without a build host.
#
# What each line of the report means:
#
#   PASS-UNIT         offline assertion over repository sources (no artifact).
#   PASS-INTEGRATION  ran a REAL tool over a REAL fixture (dpkg-deb, xz, zip,
#                     unzip, a real es-module-lexer parse, an assembled XPI).
#   PASS-INSTALLED    observed on a built+installed browser. This script NEVER
#                     emits it — it has no browser. candidate-acceptance.sh does.
#   FAIL              the gate ran and the assertion did not hold.
#   BLOCKED           the gate could NOT run (missing network/tool/host). Never
#                     a pass: the script exits nonzero and says what is missing.
#
# NOT RUN here, on purpose:
#   * cargo (test/clippy/build) — native/vault-host and native/vpn-helper are
#     EXCLUDED from the shipping scope (release/scope-manifest.json); their CI is
#     .github/workflows/experimental.yml. This script therefore makes NO claim
#     about the native hosts, rather than implying it covered them.
#   * every installed-browser check (first-run egress, leak capture, launcher,
#     update) — command 2.
#   * reproducibility of the BROWSER and release SIGNING — maintainer hardware
#     and the pinned repro container (docs/RELEASE-CHECKLIST.md).
#
# The npm step needs registry access. When it is unavailable this gate reports
# BLOCKED and EXITS NONZERO (it is NOT a pass and MUST NOT be treated as one).
# Set OPENBOOK_GATE_ALLOW_OFFLINE=1 to acknowledge an offline dev run: the npm
# steps are then reported BLOCKED but the gate still fails unless every other
# gate passed AND you accept that the compile/Jest evidence is missing (exit 3).
#
# Usage:
#   build/scripts/release-gate.sh            run in the working tree
#   build/scripts/release-gate.sh --clean    run in a pristine EXPORT of the tree
#                                            (no node_modules, no .git) — the
#                                            only way to prove the gates
#                                            bootstrap their own dependencies
#                                            (OB6-07) and need nothing from the
#                                            developer's checkout. CI runs the
#                                            same gates as separate jobs on a
#                                            fresh clone (.github/workflows/ci.yml).
#
# The export has no git metadata. One gate (tests/release/test_build_provenance.py)
# replays a historical implementation: it loads a committed fixture pinned by
# SHA-256 and git blob id, so it runs in the export with every defect
# reproduction intact. Only its extra cross-check against git history is NOT RUN
# there; the mode is printed under the gate list (GIT-VERIFIED or HASH-PINNED).
set -uo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." >/dev/null 2>&1 && pwd)"

CLEAN=0
for arg in "$@"; do
  case "$arg" in
    --clean) CLEAN=1 ;;
    -h|--help) sed -n '1,60p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "release-gate.sh: unknown argument: $arg (try --help)" >&2; exit 2 ;;
  esac
done

# --- --clean: re-exec inside a pristine export -------------------------------
# Exports the tree WITHOUT node_modules (git archive from HEAD when this is a
# git checkout; a pruned copy otherwise, because a released source tarball has
# no .git) and re-runs there. Proves the gates install what they need instead of
# silently borrowing a developer's leftover node_modules.
if [[ "$CLEAN" -eq 1 ]]; then
  export_dir="$(mktemp -d "${TMPDIR:-/tmp}/openbook-gate-clean.XXXXXX")"
  echo "== Clean export =="
  # Which source? `git archive HEAD` is the CI case and is exactly reproducible.
  # But in a DIRTY working tree it exports the last commit, so a developer could
  # watch --clean pass and conclude their uncommitted fix passed when the fix was
  # never in the export (and a brand-new untracked file — tools/gate-deps/ was
  # one — would be missing outright). So: archive HEAD only when the tree is
  # clean, otherwise copy the WORKING TREE and say which one was used.
  dirty=""
  if git -C "$REPO_ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    dirty="$(git -C "$REPO_ROOT" status --porcelain 2>/dev/null)"
  fi
  if [[ -n "$dirty" ]]; then
    echo "  source: pruned copy of the WORKING TREE"
    echo "  NOTE: the working tree has uncommitted changes, so this did NOT use"
    echo "        'git archive HEAD' — it copied your tree as it is right now."
  elif git -C "$REPO_ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    echo "  source: git archive HEAD ($(git -C "$REPO_ROOT" rev-parse --short HEAD)) — clean tree"
  else
    echo "  source: pruned copy (no .git — released source tarball layout)"
  fi
  if [[ -z "$dirty" ]] && git -C "$REPO_ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    git -C "$REPO_ROOT" archive HEAD | tar -x -C "$export_dir" || {
      echo "  FAIL: git archive export failed"; exit 1; }
  else
    tar -C "$REPO_ROOT" \
        --exclude=./.git --exclude=node_modules --exclude=./dist \
        --exclude='./extensions/*/dist' -cf - . | tar -x -C "$export_dir" || {
      echo "  FAIL: pruned copy failed"; exit 1; }
  fi
  # mktemp -d creates the export 0700. Run as root, the launcher gate drops to an
  # unprivileged user to prove the launcher starts for one, and that user could
  # not even traverse into the export — a failure of this wrapper, not of the
  # launcher. The export holds only the public source tree, so make it readable.
  chmod 0755 "$export_dir"
  # Belt and braces: the export must contain ZERO node_modules.
  nm_count="$(find "$export_dir" -name node_modules | wc -l | tr -d ' ')"
  echo "  node_modules directories in the export: $nm_count (must be 0)"
  [[ "$nm_count" == "0" ]] || { echo "  FAIL: the export is not clean"; exit 1; }
  echo "  export: $export_dir"
  echo "  node:   $(command -v node >/dev/null 2>&1 && node --version || echo 'not installed')"
  echo "  npm:    $(command -v npm  >/dev/null 2>&1 && npm --version  || echo 'not installed')"
  echo "  python: $(python3 --version 2>&1)"
  exec bash "$export_dir/build/scripts/release-gate.sh"
fi

cd "$REPO_ROOT"
fail=0
blocked=0

# Per-run isolated log directory (OBT4-16 / T5-16): never fixed /tmp names, and
# logs are PERSISTED (not deleted on exit) so failure diagnostics survive the
# run. Override with OPENBOOK_GATE_LOGDIR. The path is printed at the end.
LOGDIR="${OPENBOOK_GATE_LOGDIR:-$(mktemp -d "${TMPDIR:-/tmp}/openbook-gate.XXXXXX")}"
mkdir -p "$LOGDIR"

section() { printf '\n== %s ==\n' "$1"; }

# A failed `npm ci` is only a network BLOCK when the log shows a genuine registry/
# DNS/connectivity signature. A lockfile drift, peer-dep conflict (ERESOLVE), or
# failed lifecycle script is a REAL failure, not "the registry was down" — do not
# excuse it as BLOCKED (OBT4-16).
_is_network_failure() {
  grep -qiE 'ENOTCACHED|EAI_AGAIN|ETIMEDOUT|ECONNREFUSED|ENOTFOUND|network|getaddrinfo|request to .* failed|socket hang up' "$1"
}

# --- gate dependencies FIRST (OB6-07) ----------------------------------------
# tests/install-upgrade/test_component_assembly.py proves the packaging
# dependency closure with a REAL JavaScript parser. Until this bootstrap existed
# the Python gates ran BEFORE any npm step, so the parser was never installed and
# the gate exited 77 (SKIP) — which is not a pass and turned CI red.
# tools/gate-deps is a tiny dedicated root holding only the LOCKED parser, so no
# extension toolchain and no unpinned dependency enters the gate path.
section "Gate dependencies (locked parser for the packaging closure gate)"
LEXER="tools/gate-deps/node_modules/es-module-lexer/dist/lexer.cjs"
gatedeps_blocked=0
gd_log="$LOGDIR/npm-ci-gate-deps.log"
if ! command -v npm >/dev/null 2>&1; then
  echo "  BLOCKED — npm is not installed; cannot install the locked gate parser"
  gatedeps_blocked=1
elif npm ci --prefix tools/gate-deps >"$gd_log" 2>&1; then
  echo "  PASS-INTEGRATION npm ci --prefix tools/gate-deps (es-module-lexer $(node -p "require('./tools/gate-deps/node_modules/es-module-lexer/package.json').version" 2>/dev/null || echo '?'))"
elif _is_network_failure "$gd_log"; then
  if [[ -f "$LEXER" ]]; then
    # The installed parser was not just installed from the lockfile, so nothing proves
    # it IS the locked version. Say BLOCKED AND record it: printing BLOCKED while the
    # run still ended green was the defect (review CI-06).
    echo "  BLOCKED npm registry unavailable — reusing an already-installed parser that was NOT verified against the lockfile"
    gatedeps_blocked=1; blocked=1
  else
    echo "  BLOCKED npm registry unavailable and no parser installed: $(tail -1 "$gd_log" 2>/dev/null)"
    gatedeps_blocked=1
  fi
else
  echo "  FAIL tools/gate-deps — npm ci failed for a NON-network reason (lockfile/deps/lifecycle): $(tail -1 "$gd_log" 2>/dev/null)"
  fail=1
fi

section "Offline Python gates (logs: $LOGDIR)"
# tests/release/test_*.py is GLOBBED so a new release gate (e.g.
# tests/release/test_patch_scope.py) is picked up without editing this list.
for t in tests/phase0/test_phase0_structure.py tests/privacy-regression/test_*.py \
         tests/phase1/test_phase1_config.py tests/release/test_*.py \
         tests/desktop-integration/test_desktop_and_launcher.py \
         tests/install-upgrade/test_deb_build.py tests/install-upgrade/test_component_assembly.py \
         tests/install-upgrade/test_apt_repo.py tests/leak/test_egress_classifier.py \
         tests/leak/failclosed_sim.py tests/leak/leak_assertions.py \
         tests/repro/test_repro_diff.py tests/repro/test_docker_base_pinned.py; do
  _log="$LOGDIR/$(echo "$t" | tr '/' '_').log"
  # Preserve each gate's diagnostics to a persistent per-test log (never /dev/null);
  # show the tail inline on failure so CI logs carry the reason.
  python3 "$t" >"$_log" 2>&1; rc=$?
  if [[ "$rc" -eq 0 ]]; then
    echo "  PASS $t"
  elif [[ "$rc" -eq 77 ]]; then
    # 77 is the project's SKIP convention. A SKIP is NOT a pass: the gate did not
    # run. It is BLOCKED only if we already know why (the parser bootstrap above
    # could not reach the registry); otherwise it is a real FAIL.
    if [[ "$gatedeps_blocked" -eq 1 ]]; then
      echo "  BLOCKED $t (exit 77 SKIP — gate dependencies could not be installed; not a pass)"; blocked=1
    else
      echo "  FAIL $t (exit 77 SKIP is not a pass — the gate did not run; see $_log)"; tail -5 "$_log" | sed 's/^/    /'; fail=1
    fi
  else
    echo "  FAIL $t (see $_log)"; tail -15 "$_log" | sed 's/^/    /'; fail=1
  fi
done

# Say which provenance mode the historical-fixture gate ran in, so a reader of
# this report knows whether the git cross-check was part of it.
_prov_log="$LOGDIR/tests_release_test_build_provenance.py.log"
if [[ -f "$_prov_log" ]]; then
  grep -h -m1 -o 'provenance mode: [A-Z-]*' "$_prov_log" | sed 's/^/  build-provenance fixture — /' || true
fi

section "node:test regressions (deps-free)"
if "$REPO_ROOT/tools/tsrun/run.sh" \
     extensions/proxy-manager/nodetests/*.nodetest.ts \
     extensions/ai-sidebar/nodetests/*.nodetest.ts >"$LOGDIR/nodetest.log" 2>&1; then
  grep -E "^# (tests|pass|fail)" "$LOGDIR/nodetest.log" | sed 's/^/  /'
else
  echo "  FAIL node:test"; tail -20 "$LOGDIR/nodetest.log"; fail=1
fi

section "Shell syntax"
if find build/scripts ci tests branding packaging tools -type f -name '*.sh' -print0 \
     | xargs -0 -n1 bash -n; then echo "  PASS"; else echo "  FAIL"; fail=1; fi

section "Locked extension build + test (strict compiler + Jest)"
# Only the extensions release/scope-manifest.json marks as INCLUDED: vault-ui is
# EXCLUDED and is covered by .github/workflows/experimental.yml.
npm_blocked=0
mapfile -t GATE_EXTS < <(python3 -c 'import json;s=json.load(open("release/scope-manifest.json"));[print(c["id"]) for c in s["preview"]["components"]["included"] if c.get("kind")=="extension"]' 2>/dev/null)
if [[ "${#GATE_EXTS[@]}" -eq 0 ]]; then
  echo "  FAIL — release/scope-manifest.json lists no included extensions"; fail=1
fi
for ext in "${GATE_EXTS[@]}"; do
  [[ -n "$ext" ]] || continue
  ci_log="$LOGDIR/npm-ci-$ext.log"
  bt_log="$LOGDIR/npm-bt-$ext.log"
  if (cd "extensions/$ext" && npm ci >"$ci_log" 2>&1); then
    if (cd "extensions/$ext" && npm run build >"$bt_log" 2>&1 && npm test >>"$bt_log" 2>&1); then
      echo "  PASS-INTEGRATION extensions/$ext (npm ci + build + test)"
    else
      echo "  FAIL extensions/$ext (build or test failed): $(tail -1 "$bt_log" 2>/dev/null)"; fail=1
    fi
  elif _is_network_failure "$ci_log"; then
    echo "  BLOCKED extensions/$ext — npm registry unavailable (network): $(tail -1 "$ci_log" 2>/dev/null)"
    npm_blocked=1
  else
    echo "  FAIL extensions/$ext — npm ci failed for a NON-network reason (lockfile/deps/lifecycle): $(tail -1 "$ci_log" 2>/dev/null)"; fail=1
  fi
done

section "Result"
echo "kinds: PASS-UNIT (source assertion) | PASS-INTEGRATION (real tool, real fixture)"
echo "       PASS-INSTALLED (built browser — NEVER produced here) | FAIL | BLOCKED (could not run)"
echo "NOT RUN: cargo test/clippy/build (native hosts are EXCLUDED from the shipping"
echo "       scope — see .github/workflows/experimental.yml), every installed-browser"
echo "       check, browser reproducibility, and release signing."
echo "logs: $LOGDIR"
if [[ "$fail" -ne 0 ]]; then
  echo "COMPONENT GATES: FAIL"; exit 1
fi
if [[ "$npm_blocked" -ne 0 || "$blocked" -ne 0 || "$gatedeps_blocked" -ne 0 ]]; then
  if [[ "${OPENBOOK_GATE_ALLOW_OFFLINE:-0}" == "1" ]]; then
    echo "COMPONENT GATES: INCOMPLETE (BLOCKED steps could not run offline; every gate that DID run passed). NOT a pass."
    exit 3
  fi
  echo "COMPONENT GATES: FAIL — one or more gates could not run (registry unavailable). Run on a networked host; do NOT treat as passed."
  exit 2
fi
echo "COMPONENT GATES: PASS — component layer only (locked compile + Jest + packaging fixtures)."
echo "Installed-browser acceptance is NOT covered: run build/scripts/candidate-acceptance.sh on a build host."
exit 0
