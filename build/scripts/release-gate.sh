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
#   build/scripts/release-gate.sh [--evidence-out FILE] [--candidate-sha256 HEX]
#                                            additionally write the machine-readable
#                                            `component-gates` evidence row (see below)
#   build/scripts/release-gate.sh --clean    run in a pristine EXPORT of the tree
#                                            (no node_modules anywhere) — this is
#                                            what CI does, and it is the only way
#                                            to prove the gates bootstrap their
#                                            own dependencies (OB6-07).
#
# EVIDENCE ROW. Promotion requires a `component-gates` row in an evidence manifest;
# nothing produced one (release/evidence-manifest.json carried a hand-written row).
# This script now writes it: {"manifest_kind": "openbook-evidence-manifest", "gates":
# [{"id": "component-gates", "kind": "fixture-integration", "status": PASS|FAIL|BLOCKED,
# "exit_code", "candidate_sha256", "source_revision", "source_tree_dirty", "source_kind",
# "exported_tree_sha256", "blocked_reasons", "results":
# [{name, status, exit_code, log_sha256}...]}]}. A row with no --candidate-sha256 binds
# to no candidate, which promotion refuses; a run that skipped or blocked anything is
# never PASS; the row is written for FAIL and BLOCKED runs too.
#
# WHO RUNS IT. Run it as an ordinary user with passwordless sudo (a CI runner, a developer
# machine), the context CI gives the same suites and the one tests/README.md documents. One of
# its Python gates, tests/install-upgrade/test_rehearse_update.py, needs real root (unshare,
# chroot) while test_deb_build.py needs a non-root user, so a single uid could never pass both:
# this script runs the first through `sudo -n` as CI does and everything else as you. Where
# passwordless sudo is not available the gate still exits 77 and is still counted as a FAIL:
# nothing is skipped, excused or weakened (ADR-0062). Started as root it remains the context
# tests/README.md documents as failing (test_deb_build.py, test_evidence_manifest_guard.py).
set -uo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." >/dev/null 2>&1 && pwd)"

CLEAN=0
EVIDENCE_OUT="" CANDIDATE_SHA="" EMIT_FROM="" EMIT_RC="" PRIVILEGE_PLAN=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --clean) CLEAN=1; shift ;;
    --evidence-out) EVIDENCE_OUT="${2:?--evidence-out needs a file}"; shift 2 ;;
    --candidate-sha256) CANDIDATE_SHA="${2:?--candidate-sha256 needs a hex digest}"; shift 2 ;;
    --privilege-plan) PRIVILEGE_PLAN="${2:?}"; shift 2 ;;            # internal: tests/release/test_release_gate_privilege.py
    --emit-from) EMIT_FROM="${2:?}"; EMIT_RC="${3:?}"; shift 3 ;;   # internal: tests/release/test_release_gate_evidence.py
    -h|--help) sed -n '1,60p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "release-gate.sh: unknown argument: $1 (try --help)" >&2; exit 2 ;;
  esac
done
if [[ -n "$CANDIDATE_SHA" && ! "$CANDIDATE_SHA" =~ ^[0-9a-fA-F]{64}$ ]]; then
  echo "release-gate.sh: --candidate-sha256 must be 64 hex characters" >&2; exit 2
fi

# emit_evidence RESULTS_TSV EXIT_CODE : write the component-gates row. RESULTS_TSV has
# one line per executed check: name <TAB> PASS|FAIL|BLOCKED <TAB> exit-code <TAB> log.
emit_evidence() {
  local tsv="$1" rc="$2"
  [[ -n "$EVIDENCE_OUT" ]] || return 0
  OB_TSV="$tsv" OB_RC="$rc" OB_OUT="$EVIDENCE_OUT" OB_CAND="${CANDIDATE_SHA,,}" OB_ROOT="$REPO_ROOT" \
    python3 -I - <<'PYEV' || echo "release-gate.sh: could not write the evidence row" >&2
import hashlib, json, os, subprocess, sys
rows = []
tsv = os.environ["OB_TSV"]
if os.path.isfile(tsv):
    for line in open(tsv, encoding="utf-8"):
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 3:
            continue
        name, status, code = parts[0], parts[1], parts[2]
        log = parts[3] if len(parts) > 3 else ""
        digest = None
        if log and os.path.isfile(log):
            digest = hashlib.sha256(open(log, "rb").read()).hexdigest()
        rows.append({"name": name, "status": status, "exit_code": int(code) if code.lstrip("-").isdigit() else None,
                     "log_sha256": digest})
rc = int(os.environ["OB_RC"])
statuses = {r["status"] for r in rows}
if not rows:
    status = "NOT_RUN"           # nothing executed: never a pass
elif "FAIL" in statuses or rc == 1:
    status = "FAIL"
elif "BLOCKED" in statuses or rc != 0:
    status = "BLOCKED"
else:
    status = "PASS"
def git(*a):
    try:
        r = subprocess.run(["git", "-C", os.environ["OB_ROOT"], *a], capture_output=True, text=True, timeout=30)
        return r.stdout.strip() if r.returncode == 0 else None
    except Exception:
        return None
# R3-03: the revision and the dirtiness are facts about the SOURCE the gates ran on. A --clean run
# executes in an export with no .git, where git answers nothing: the old code then recorded
# dirty=False for any tree and took the revision from an environment variable. --clean now measures
# both BEFORE exporting and hands them down with the hash of the exported tree; a run that can
# determine neither is BLOCKED with null fields (promotion needs source_tree_dirty is False).
blocked_reasons = []
clean_dirty = os.environ.get("OPENBOOK_GATE_SOURCE_DIRTY")
if clean_dirty in ("true", "false"):
    src_kind = "clean-export"
    rev = os.environ.get("OPENBOOK_GATE_SOURCE_REVISION") or None
    dirty = clean_dirty == "true"
    export_tree = os.environ.get("OPENBOOK_GATE_EXPORT_TREE_SHA256") or None
else:
    src_kind = "git-checkout"
    rev = git("rev-parse", "HEAD")
    st = git("status", "--porcelain")
    dirty = None if st is None else bool(st)
    export_tree = None
    if rev is None or dirty is None:
        rev, dirty = None, None
        blocked_reasons.append("not a git work tree: the source revision and dirtiness cannot be determined")
if src_kind == "clean-export" and (rev is None):
    blocked_reasons.append("the clean export was made from a tree whose revision could not be determined (no .git)")
if blocked_reasons and status == "PASS":
    status = "BLOCKED"
row = {
    "id": "component-gates", "kind": "fixture-integration", "status": status,
    "command": "build/scripts/release-gate.sh", "exit_code": rc,
    "candidate_sha256": os.environ.get("OB_CAND") or None,
    "source_revision": rev,
    "source_tree_dirty": dirty,
    "source_kind": src_kind,
    "exported_tree_sha256": export_tree,
    "blocked_reasons": blocked_reasons,
    "results": rows,
    "generated_by": "release-gate.sh",
}
import datetime
# promote_candidate.py refuses an evidence DOCUMENT that does not name, at its top level, the source revision the
# candidate was built from (evidence_source_problem); the row's own revision is not read for that. The first real run of
# this script's output through `promote.sh --dry-run` was refused for exactly this, because the document carried the
# revision only inside the row. The value is the row's: one measurement, stated twice, and null where it could not be made.
doc = {"manifest_kind": "openbook-evidence-manifest", "schema_version": 1,
       "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
       "source_revision": rev,
       "gates": [row]}
tmp = os.environ["OB_OUT"] + ".tmp"
with open(tmp, "w", encoding="utf-8") as fh:
    fh.write(json.dumps(doc, indent=2, sort_keys=True) + "\n")
os.replace(tmp, os.environ["OB_OUT"])
print(f"  evidence row component-gates={status} -> {os.environ['OB_OUT']}")
PYEV
}

# gate_prefix GATE : the command prefix (GATE_PREFIX) and a note (GATE_NOTE) giving the Python
# gate GATE the privilege it needs. CI runs test_deb_build.py as the runner user and
# test_rehearse_update.py through `sudo -E env "PATH=$PATH"` (ci.yml, release.yml); this loop used
# to run every gate under ONE uid, so an ordinary user got `SKIP: needs root for namespaces`
# (exit 77, a FAIL) from test_rehearse_update.py and the component-gates row could not be PASS
# for any candidate (ADR-0062). Root is NOT given a drop for test_deb_build.py: root also fails
# test_evidence_manifest_guard.py (tests/README.md, "Caveat: --clean and root"), so that drop
# would not make a root run pass and is not offered as support. The prefix is empty when the
# context cannot be had without a prompt (no sudo, a sudo that wants a password): the gate then
# exits 77 exactly as before and is still a FAIL, never an excuse.
gate_prefix() {
  GATE_PREFIX=(); GATE_NOTE=""
  case "$1" in
    tests/install-upgrade/test_rehearse_update.py)
      if [[ "$(id -u)" -ne 0 ]] && command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then
        GATE_PREFIX=(sudo -n -E env "PATH=$PATH" PYTHONDONTWRITEBYTECODE=1)
        GATE_NOTE="run as root through sudo -n"
      fi ;;
  esac
}

if [[ -n "$PRIVILEGE_PLAN" ]]; then
  gate_prefix "$PRIVILEGE_PLAN"
  printf 'prefix:'; printf ' %s' ${GATE_PREFIX[@]+"${GATE_PREFIX[@]}"}; printf '\n'
  printf 'note: %s\n' "$GATE_NOTE"
  exit 0
fi

if [[ -n "$EMIT_FROM" ]]; then
  emit_evidence "$EMIT_FROM" "$EMIT_RC"; exit $?
fi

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
  # Measured HERE, from the source, before anything is exported (R3-03): the export has no .git.
  src_rev=""; src_dirty="unknown"
  if git -C "$REPO_ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    src_rev="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || true)"
    [[ -n "$dirty" ]] && src_dirty="true" || src_dirty="false"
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
  # Belt and braces: the export must contain ZERO node_modules.
  nm_count="$(find "$export_dir" -name node_modules | wc -l | tr -d ' ')"
  echo "  node_modules directories in the export: $nm_count (must be 0)"
  [[ "$nm_count" == "0" ]] || { echo "  FAIL: the export is not clean"; exit 1; }
  echo "  export: $export_dir"
  echo "  node:   $(command -v node >/dev/null 2>&1 && node --version || echo 'not installed')"
  echo "  npm:    $(command -v npm  >/dev/null 2>&1 && npm --version  || echo 'not installed')"
  echo "  python: $(python3 --version 2>&1)"
  _pass=()
  [[ -n "$EVIDENCE_OUT" ]] && _pass+=(--evidence-out "$EVIDENCE_OUT")
  [[ -n "$CANDIDATE_SHA" ]] && _pass+=(--candidate-sha256 "$CANDIDATE_SHA")
  export_tree_sha="$(python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import source_chain as c; print(c.tree_hash(sys.argv[2])[0])' \
                       "$export_dir/build/scripts" "$export_dir" 2>/dev/null)" || export_tree_sha=""
  echo "  source revision: ${src_rev:-UNKNOWN (no git)}  dirty: $src_dirty  exported tree sha256: ${export_tree_sha:-?}"
  # An unknown dirtiness is passed as 'unknown': the evidence row is then BLOCKED, never clean.
  OPENBOOK_SOURCE_REVISION="${OPENBOOK_SOURCE_REVISION:-$src_rev}" \
  OPENBOOK_GATE_SOURCE_REVISION="$src_rev" OPENBOOK_GATE_SOURCE_DIRTY="$src_dirty" \
  OPENBOOK_GATE_EXPORT_TREE_SHA256="$export_tree_sha" \
    exec bash "$export_dir/build/scripts/release-gate.sh" "${_pass[@]}"
fi

cd "$REPO_ROOT"
fail=0
blocked=0

# Per-run isolated log directory (OBT4-16 / T5-16): never fixed /tmp names, and
# logs are PERSISTED (not deleted on exit) so failure diagnostics survive the
# run. Override with OPENBOOK_GATE_LOGDIR. The path is printed at the end.
LOGDIR="${OPENBOOK_GATE_LOGDIR:-$(mktemp -d "${TMPDIR:-/tmp}/openbook-gate.XXXXXX")}"
mkdir -p "$LOGDIR"
RESULTS="$LOGDIR/results.tsv"; : > "$RESULTS"
rec() { printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "${4:-}" >> "$RESULTS"; }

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
  rec "gate-deps npm ci" BLOCKED 127
  gatedeps_blocked=1
elif npm ci --prefix tools/gate-deps >"$gd_log" 2>&1; then
  rec "gate-deps npm ci" PASS 0 "$gd_log"
  echo "  PASS-INTEGRATION npm ci --prefix tools/gate-deps (es-module-lexer $(node -p "require('./tools/gate-deps/node_modules/es-module-lexer/package.json').version" 2>/dev/null || echo '?'))"
elif _is_network_failure "$gd_log"; then
  if [[ -f "$LEXER" ]]; then
    # Reusing a parser that could not be re-verified against the lockfile is not a
    # clean pass: record it AND count it so the final result cannot end PASS
    # (c3631cd review; main review CI-06).
    echo "  BLOCKED npm registry unavailable — reusing an already-installed parser that was NOT verified against the lockfile"
    gatedeps_blocked=1; blocked=1
    rec "gate-deps npm ci" BLOCKED 1 "$gd_log"
  else
    echo "  BLOCKED npm registry unavailable and no parser installed: $(tail -1 "$gd_log" 2>/dev/null)"
    gatedeps_blocked=1
    rec "gate-deps npm ci" BLOCKED 1 "$gd_log"
  fi
else
  echo "  FAIL tools/gate-deps — npm ci failed for a NON-network reason (lockfile/deps/lifecycle): $(tail -1 "$gd_log" 2>/dev/null)"
  fail=1
  rec "gate-deps npm ci" FAIL 1 "$gd_log"
fi

section "Offline Python gates (logs: $LOGDIR)"
# tests/release/test_*.py is GLOBBED so a new release gate (e.g.
# tests/release/test_patch_scope.py) is picked up without editing this list.
for t in tests/phase0/test_phase0_structure.py tests/privacy-regression/test_*.py \
         tests/phase1/test_phase1_config.py tests/release/test_*.py \
         tests/desktop-integration/test_desktop_and_launcher.py \
         tests/install-upgrade/test_deb_build.py tests/install-upgrade/test_component_assembly.py \
         tests/install-upgrade/test_apt_repo.py tests/install-upgrade/test_rehearse_update.py \
         tests/install-upgrade/test_ext_dist_fresh.py \
         tests/leak/test_egress_classifier.py \
         tests/leak/failclosed_sim.py tests/leak/leak_assertions.py \
         tests/leak/test_leak_assertions_values.py tests/leak/test_capture_parser.py \
         tests/leak/test_egress_observer_logic.py tests/leak/test_capture_validity.py \
         tests/leak/test_driven_scenarios_logic.py \
         tests/leak/test_detector_mutations.py tests/leak/test_first_run_scaffold.py \
         tests/leak/test_capture_hardening.py \
         tests/acceptance/test_expectations_are_real_prefs.py \
         tests/acceptance/test_marionette_probe.py tests/acceptance/test_marionette_probe_mutations.py \
         tests/acceptance/test_private_window_plan.py \
         tests/repro/test_repro_diff.py tests/repro/test_docker_base_pinned.py \
         tests/repro/test_repro_build.py \
         tests/repro/test_path_remapping_config.py \
         tests/repro/test_rfp_targets_patch.py; do
  _log="$LOGDIR/$(echo "$t" | tr '/' '_').log"
  # Preserve each gate's diagnostics to a persistent per-test log (never /dev/null);
  # show the tail inline on failure so CI logs carry the reason.
  gate_prefix "$t"
  ${GATE_PREFIX[@]+"${GATE_PREFIX[@]}"} python3 "$t" >"$_log" 2>&1; rc=$?
  if [[ "$rc" -eq 0 ]]; then
    echo "  PASS $t${GATE_NOTE:+ ($GATE_NOTE)}"; rec "$t" PASS 0 "$_log"
  elif [[ "$rc" -eq 77 ]]; then
    # 77 is the project's SKIP convention. A SKIP is NOT a pass: the gate did not
    # run. It is BLOCKED only if we already know why (the parser bootstrap above
    # could not reach the registry); otherwise it is a real FAIL.
    if [[ "$gatedeps_blocked" -eq 1 ]]; then
      echo "  BLOCKED $t (exit 77 SKIP: the gate reports a missing prerequisite — $(grep -iE 'skip|blocked|not installed|unavailable|requires' "$_log" 2>/dev/null | head -1 | cut -c1-160 || true); the locked gate parser is also unavailable, so this is not counted as a failure; not a pass)"; blocked=1
      rec "$t" BLOCKED 77 "$_log"
    else
      echo "  FAIL $t (exit 77 SKIP is not a pass — the gate did not run; see $_log)"; tail -5 "$_log" | sed 's/^/    /'; fail=1
      rec "$t" FAIL 77 "$_log"
    fi
  else
    echo "  FAIL $t (see $_log)"; tail -15 "$_log" | sed 's/^/    /'; fail=1
    rec "$t" FAIL "$rc" "$_log"
  fi
done

section "node:test regressions (deps-free)"
if ! command -v node >/dev/null 2>&1; then
  echo "  BLOCKED node:test — node is not installed (a missing tool, not a test failure)"; blocked=1
  rec "node:test regressions" BLOCKED 127
elif "$REPO_ROOT/tools/tsrun/run.sh" \
     extensions/proxy-manager/nodetests/*.nodetest.ts \
     extensions/ai-sidebar/nodetests/*.nodetest.ts >"$LOGDIR/nodetest.log" 2>&1; then
  grep -E "^# (tests|pass|fail)" "$LOGDIR/nodetest.log" | sed 's/^/  /'
  rec "node:test regressions" PASS 0 "$LOGDIR/nodetest.log"
else
  echo "  FAIL node:test"; tail -20 "$LOGDIR/nodetest.log"; fail=1
  rec "node:test regressions" FAIL 1 "$LOGDIR/nodetest.log"
fi

section "Shell syntax"
if find build/scripts ci tests branding packaging tools -type f -name '*.sh' -print0 \
     | xargs -0 -n1 bash -n; then echo "  PASS"; rec "shell syntax" PASS 0; else echo "  FAIL"; fail=1; rec "shell syntax" FAIL 1; fi

section "Locked extension build + test (strict compiler + Jest)"
# Only the extensions release/scope-manifest.json marks as INCLUDED: vault-ui is
# EXCLUDED and is covered by .github/workflows/experimental.yml.
npm_blocked=0
mapfile -t GATE_EXTS < <(python3 -c 'import json;s=json.load(open("release/scope-manifest.json"));[print(c["id"]) for c in s["preview"]["components"]["included"] if c.get("kind")=="extension"]' 2>/dev/null)
if [[ "${#GATE_EXTS[@]}" -eq 0 ]]; then
  echo "  FAIL — release/scope-manifest.json lists no included extensions"; fail=1
  rec "locked extension builds" FAIL 1
fi
for ext in "${GATE_EXTS[@]}"; do
  [[ -n "$ext" ]] || continue
  if ! command -v npm >/dev/null 2>&1 || ! command -v node >/dev/null 2>&1; then
    echo "  BLOCKED extensions/$ext — npm/node is not installed (a missing tool, not a lockfile or dependency failure)"
    npm_blocked=1
    rec "extensions/$ext npm ci+build+test" BLOCKED 127
    continue
  fi
  ci_log="$LOGDIR/npm-ci-$ext.log"
  bt_log="$LOGDIR/npm-bt-$ext.log"
  if (cd "extensions/$ext" && npm ci >"$ci_log" 2>&1); then
    if (cd "extensions/$ext" && npm run build >"$bt_log" 2>&1 && npm test >>"$bt_log" 2>&1); then
      echo "  PASS-INTEGRATION extensions/$ext (npm ci + build + test)"; rec "extensions/$ext npm ci+build+test" PASS 0 "$bt_log"
    else
      echo "  FAIL extensions/$ext (build or test failed): $(tail -1 "$bt_log" 2>/dev/null)"; fail=1
      rec "extensions/$ext npm ci+build+test" FAIL 1 "$bt_log"
    fi
  elif _is_network_failure "$ci_log"; then
    echo "  BLOCKED extensions/$ext — npm registry unavailable (network): $(tail -1 "$ci_log" 2>/dev/null)"
    npm_blocked=1
    rec "extensions/$ext npm ci+build+test" BLOCKED 1 "$ci_log"
  else
    echo "  FAIL extensions/$ext — npm ci failed for a NON-network reason (lockfile/deps/lifecycle): $(tail -1 "$ci_log" 2>/dev/null)"; fail=1
    rec "extensions/$ext npm ci+build+test" FAIL 1 "$ci_log"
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
  echo "COMPONENT GATES: FAIL"; emit_evidence "$RESULTS" 1; exit 1
fi
if [[ "$npm_blocked" -ne 0 || "$blocked" -ne 0 || "$gatedeps_blocked" -ne 0 ]]; then
  if [[ "${OPENBOOK_GATE_ALLOW_OFFLINE:-0}" == "1" ]]; then
    echo "COMPONENT GATES: INCOMPLETE (BLOCKED steps could not run offline; every gate that DID run passed). NOT a pass."
    emit_evidence "$RESULTS" 3; exit 3
  fi
  echo "COMPONENT GATES: FAIL — one or more gates could not run (registry unavailable). Run on a networked host; do NOT treat as passed."
  emit_evidence "$RESULTS" 2; exit 2
fi
echo "COMPONENT GATES: PASS — component layer only (locked compile + Jest + packaging fixtures)."
echo "Installed-browser acceptance is NOT covered: run build/scripts/candidate-acceptance.sh on a build host."
emit_evidence "$RESULTS" 0
exit 0
