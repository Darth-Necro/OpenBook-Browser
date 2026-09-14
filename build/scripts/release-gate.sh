#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# OpenBook — ONE reusable release gate (T2-20). Runs every offline regression
# that must pass before an artifact may be assembled/promoted:
#   * all offline Python gates (privacy, release, scope, permissions, packaging,
#     desktop/deb, leak, repro),
#   * the dependency-free node:test regression suites (proxy + AI), and
#   * the locked per-extension `npm ci && npm run build && npm test` (strict
#     compiler + Jest) — the AUTHORITATIVE compile/test.
#
# The npm step needs registry access. When it is unavailable this gate reports
# BLOCKED and EXITS NONZERO (it is NOT a pass and MUST NOT be treated as one).
# Set OPENBOOK_GATE_ALLOW_OFFLINE=1 to acknowledge an offline dev run: the npm
# step is then reported BLOCKED but the gate still fails unless every other gate
# passed AND you accept that the compile/Jest evidence is missing (exit 3).
set -uo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." >/dev/null 2>&1 && pwd)"
cd "$REPO_ROOT"
fail=0

# Per-run isolated log directory (OBT4-16 / T5-16): never fixed /tmp names, and
# logs are PERSISTED (not deleted on exit) so failure diagnostics survive the
# run. Override with OPENBOOK_GATE_LOGDIR. The path is printed at the end.
LOGDIR="${OPENBOOK_GATE_LOGDIR:-$(mktemp -d "${TMPDIR:-/tmp}/openbook-gate.XXXXXX")}"
mkdir -p "$LOGDIR"

section() { printf '\n== %s ==\n' "$1"; }

section "Offline Python gates (logs: $LOGDIR)"
for t in tests/phase0/test_phase0_structure.py tests/privacy-regression/test_*.py \
         tests/phase1/test_phase1_config.py tests/release/test_release_layer.py \
         tests/release/test_scope_manifest.py tests/release/test_verify_permissions.py \
         tests/release/test_package_identity.py tests/desktop-integration/test_desktop_and_launcher.py \
         tests/install-upgrade/test_deb_build.py tests/install-upgrade/test_component_assembly.py \
         tests/install-upgrade/test_apt_repo.py tests/leak/test_egress_classifier.py \
         tests/leak/failclosed_sim.py tests/leak/leak_assertions.py \
         tests/repro/test_repro_diff.py tests/repro/test_docker_base_pinned.py; do
  _log="$LOGDIR/$(echo "$t" | tr '/' '_').log"
  # Preserve each gate's diagnostics to a persistent per-test log (never /dev/null);
  # show the tail inline on failure so CI logs carry the reason.
  if python3 "$t" >"$_log" 2>&1; then echo "  PASS $t"; else echo "  FAIL $t (see $_log)"; tail -15 "$_log" | sed 's/^/    /'; fail=1; fi
done

section "node:test regressions (deps-free)"
if "$REPO_ROOT/tools/tsrun/run.sh" \
     extensions/proxy-manager/nodetests/*.nodetest.ts \
     extensions/ai-sidebar/nodetests/*.nodetest.ts \
     frontend/home/nodetests/*.nodetest.ts >"$LOGDIR/nodetest.log" 2>&1; then
  grep -E "^# (tests|pass|fail)" "$LOGDIR/nodetest.log" | sed 's/^/  /'
else
  echo "  FAIL node:test"; tail -20 "$LOGDIR/nodetest.log"; fail=1
fi

section "Shell syntax"
if find build/scripts ci tests branding packaging tools -type f -name '*.sh' -print0 \
     | xargs -0 -n1 bash -n; then echo "  PASS"; else echo "  FAIL"; fail=1; fi

section "Locked extension build + test (strict compiler + Jest)"
npm_blocked=0
# A failed `npm ci` is only a network BLOCK when the log shows a genuine registry/
# DNS/connectivity signature. A lockfile drift, peer-dep conflict (ERESOLVE), or
# failed lifecycle script is a REAL failure, not "the registry was down" — do not
# excuse it as BLOCKED (OBT4-16).
_is_network_failure() {
  grep -qiE 'ENOTCACHED|EAI_AGAIN|ETIMEDOUT|ECONNREFUSED|ENOTFOUND|network|getaddrinfo|request to .* failed|socket hang up' "$1"
}
for ext in proxy-manager ai-sidebar vault-ui; do
  ci_log="$LOGDIR/npm-ci-$ext.log"
  bt_log="$LOGDIR/npm-bt-$ext.log"
  if (cd "extensions/$ext" && npm ci >"$ci_log" 2>&1); then
    if (cd "extensions/$ext" && npm run build >"$bt_log" 2>&1 && npm test >>"$bt_log" 2>&1); then
      echo "  PASS extensions/$ext (npm ci + build + test)"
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
if [[ "$fail" -ne 0 ]]; then
  echo "RELEASE GATE: FAIL"; exit 1
fi
if [[ "$npm_blocked" -ne 0 ]]; then
  if [[ "${OPENBOOK_GATE_ALLOW_OFFLINE:-0}" == "1" ]]; then
    echo "RELEASE GATE: INCOMPLETE (npm build/Jest BLOCKED offline; all other gates passed). NOT a release-ready pass."
    exit 3
  fi
  echo "RELEASE GATE: FAIL — npm build/Jest could not run (registry unavailable). Run on a networked host; do NOT treat as passed."
  exit 2
fi
echo "RELEASE GATE: PASS (all gates incl. locked compile + Jest)"
exit 0
