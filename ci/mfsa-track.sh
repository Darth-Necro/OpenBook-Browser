#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# OpenBook Browser — upstream security tracking (Build Plan §9 / §11).
#
# TWO jobs, one script:
#
#   ci/mfsa-track.sh              REPORT  — Mozilla Foundation Security Advisories
#                                           fixed in a Firefox NEWER than our pin,
#                                           i.e. the CVEs this build does NOT have.
#   ci/mfsa-track.sh --check-pin  GATE    — HARD check that the pin IS the current
#                                           Firefox stable. Exits nonzero if not.
#
# WHY THIS WAS REWRITTEN (tester6 audit item f): the previous version fetched
# https://www.mozilla.org/en-US/security/advisories/index.json, which does not
# exist (HTTP 404) — so the tracker reported nothing, forever. It was also wired
# into no workflow at all, and it kept a SECOND copy of the Firefox pin that
# could silently drift from the real one. All three are fixed here:
#
#   * the feed is now Mozilla's advisory SOURCE of record, the git repository
#     mozilla/foundation-security-advisories (announce/<year>/mfsa<year>-<n>.yml);
#   * --check-pin is a blocking gate in .github/workflows/ci.yml (and on a weekly
#     schedule) so a new upstream stable cannot go unnoticed for a week;
#   * the pin is READ from build/scripts/fetch-verify-upstream.sh — the single
#     source of truth. There is no FIREFOX_PIN variable in this file.
#
# NETWORK POSTURE. In the default (advisory) mode a genuine connectivity failure
# (curl 6 DNS, 7 connect, 28 timeout, or no curl at all) is a SKIP: the script
# says so and exits 0, so a pull request is not blocked by a flaky network.
# Anything else — an HTTP error, unparseable data, or a pin that is behind — is a
# real finding and exits nonzero.
#
# RELEASE MODE (--release, or OPENBOOK_MFSA_RELEASE=1) NEVER skips. A release may
# only be cut on a verdict, so "we could not look" (curl 6/7/28, or curl missing)
# exits 5 instead of 0: a skip that reads as green is how a stale pin ships. The
# release workflow also requires a FRESH result bound to the pin:
#
#   ci/mfsa-track.sh --check-pin --release --result-out FILE   writes the verdict
#   ci/mfsa-track.sh --verify-result FILE [--max-age SECONDS]  offline: the file
#       must say PASS, name the pin this checkout carries, and be recent.
#
# Usage:
#   ci/mfsa-track.sh [--pin VERSION] [--years N] [--json]
#   ci/mfsa-track.sh --check-pin [--pin VERSION]
#   ci/mfsa-track.sh -h
#
# Exit codes: 0 OK (incl. a graceful no-network skip OUTSIDE release mode); 1
# --check-pin MISMATCH (the pin is not current — rebase, §9 ~1-2 day SLA) or a
# --verify-result that does not hold; 2 usage error; 3 data was retrieved but
# could not be parsed (schema drift — fail closed, never a clean all-clear); 4
# the feed answered with an HTTP error (wrong/moved endpoint); 5 release mode and
# the lookup could not be made (no network / no curl): no verdict, so no release.
#
# Regression: tests/release/test_mfsa_track.py (curl stub, offline). The fetch
# helper writes to a FILE and must be called directly, never through $(...):
# a subshell loses FETCH_RC, which once turned a curl timeout into exit 3.

set -euo pipefail

PROG="$(basename "$0")"
REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." >/dev/null 2>&1 && pwd)"

# --- endpoints ---------------------------------------------------------------
# Advisory source of record (the repo Mozilla publishes the advisories from).
ADVISORY_API="https://api.github.com/repos/mozilla/foundation-security-advisories/contents/announce"
# Mozilla's machine-readable release index — LATEST_FIREFOX_VERSION is the
# current stable. This is the same file Mozilla's own tooling reads.
PRODUCT_DETAILS_URL="https://product-details.mozilla.org/1.0/firefox_versions.json"

MODE="report"
PIN_OVERRIDE=""
YEARS=2
OUTPUT_JSON=0
RELEASE="${OPENBOOK_MFSA_RELEASE:-0}"
RESULT_OUT=""
VERIFY_FILE=""
MAX_AGE=86400

usage() {
  cat <<USAGE
$PROG — upstream Firefox security tracking for the OpenBook pin.

Usage:
  $PROG [--pin VERSION] [--years N] [--json]   report advisories fixed AFTER the pin
  $PROG --check-pin [--pin VERSION] [--release] [--result-out FILE]
                                              HARD gate: pin must be current stable
  $PROG --verify-result FILE [--max-age SECONDS] [--pin VERSION]
                                              offline: FILE is a fresh PASS for this pin
  $PROG -h | --help

Options:
  --check-pin    Compare the pin against LATEST_FIREFOX_VERSION from
                 $PRODUCT_DETAILS_URL.
                 Exit 0 when they match, 1 when the pin is not current.
  --release      Never skip: a lookup failure (no network, no curl) exits 5.
  --result-out FILE
                 With --check-pin, write the verdict (pin, latest, status, UTC
                 time, sha256 of the index) as JSON, for --verify-result.
  --verify-result FILE
                 Check a result file offline: PASS, same pin, not older than
                 --max-age seconds (default 86400), not from the future.
  --pin VERSION  Override the pin (default: read from
                 build/scripts/fetch-verify-upstream.sh).
  --years N      How many calendar years of announce/ to scan (default: $YEARS,
                 i.e. the current and the previous year).
  --json         Emit the selected advisories as JSON instead of a table.

The pin is NOT duplicated here: it is read from build/scripts/fetch-verify-upstream.sh.
USAGE
}

info() { echo "$PROG: $*"; }
warn() { echo "$PROG: WARN: $*" >&2; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check-pin) MODE="check-pin"; shift ;;
    --pin)
      [[ $# -ge 2 ]] || { echo "$PROG: --pin requires a version" >&2; exit 2; }
      PIN_OVERRIDE="$2"; shift 2 ;;
    --years)
      [[ $# -ge 2 ]] || { echo "$PROG: --years requires a count" >&2; exit 2; }
      YEARS="$2"; shift 2 ;;
    --json) OUTPUT_JSON=1; shift ;;
    --release) RELEASE=1; shift ;;
    --result-out)
      [[ $# -ge 2 ]] || { echo "$PROG: --result-out requires a file" >&2; exit 2; }
      RESULT_OUT="$2"; shift 2 ;;
    --verify-result)
      [[ $# -ge 2 ]] || { echo "$PROG: --verify-result requires a file" >&2; exit 2; }
      MODE="verify-result"; VERIFY_FILE="$2"; shift 2 ;;
    --max-age)
      [[ $# -ge 2 ]] || { echo "$PROG: --max-age requires seconds" >&2; exit 2; }
      MAX_AGE="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "$PROG: unknown argument: $1 (try -h)" >&2; exit 2 ;;
  esac
done

[[ "$YEARS" =~ ^[1-9][0-9]*$ ]] || { echo "$PROG: --years must be a positive integer" >&2; exit 2; }
[[ "$MAX_AGE" =~ ^[1-9][0-9]*$ ]] || { echo "$PROG: --max-age must be a positive integer" >&2; exit 2; }
case "$RELEASE" in 0|1) ;; *) echo "$PROG: OPENBOOK_MFSA_RELEASE must be 0 or 1" >&2; exit 2 ;; esac

# no_verdict RC-LABEL — "we could not look". Advisory mode: SKIP, exit 0. Release
# mode: there is no verdict, so there is no release: exit 5.
no_verdict() {
  if [[ "$RELEASE" == 1 ]]; then
    echo "::error::release mode: the pin-currency lookup could not be made ($1). A release needs a verdict; a skipped check is not one." >&2
    warn "RELEASE MODE: no verdict ($1). (exit 5)"
    exit 5
  fi
  info "SKIP: no verdict. (exit 0)"
  exit 0
}

# --- the pin: READ, never duplicated -----------------------------------------
read_pin() {
  local f="$REPO_ROOT/build/scripts/fetch-verify-upstream.sh" v
  [[ -r "$f" ]] || { echo "$PROG: cannot read the pin source $f" >&2; exit 2; }
  v="$(sed -n 's/^FIREFOX_VERSION="\([^"]*\)".*/\1/p' "$f" | head -1)"
  [[ -n "$v" ]] || { echo "$PROG: no FIREFOX_VERSION= found in $f" >&2; exit 2; }
  printf '%s' "$v"
}
PIN="${PIN_OVERRIDE:-$(read_pin)}"
info "pinned Firefox version: $PIN (from build/scripts/fetch-verify-upstream.sh)"

if [[ "$MODE" != "verify-result" ]]; then
  command -v curl >/dev/null 2>&1 || {
    warn "curl not found — cannot reach the network."
    no_verdict "curl is not installed"
  }
fi

# Scratch space (also used by the fetch helper below).
WORK="$(mktemp -d "${TMPDIR:-/tmp}/openbook-mfsa.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

# fetch URL DEST — download URL into the file DEST. On failure DEST is removed
# and FETCH_RC holds curl's exit status; this function never exits.
#
# IT MUST BE CALLED DIRECTLY, never inside $(...) or a pipeline: command
# substitution runs the function in a subshell, so the FETCH_RC it sets is
# discarded and the caller sees 0 with an empty body. That is exactly how a
# curl timeout (28) used to be reported as JSON schema drift (exit 3) instead
# of a network skip. Hence the body goes to a file, not to stdout.
FETCH_RC=0
fetch() {
  FETCH_RC=0
  local url="$1" dest="$2"
  local hdr=()
  # A token lifts the api.github.com 60/hour anonymous rate limit. Optional:
  # raw.githubusercontent.com (where the advisory bodies live) does not need one.
  [[ "$url" == https://api.github.com/* && -n "${GITHUB_TOKEN:-}" ]] && \
    hdr=(-H "Authorization: Bearer ${GITHUB_TOKEN}")
  curl --fail --silent --show-error --location --proto '=https' --max-time 30 \
       -H 'Accept: application/vnd.github+json' -H 'User-Agent: openbook-mfsa-track' \
       "${hdr[@]}" -o "$dest" "$url" 2>/dev/null || FETCH_RC=$?
  [[ "$FETCH_RC" -eq 0 ]] || rm -f -- "$dest"
}

# curl 6 = DNS, 7 = connect refused/unreachable, 28 = timeout. ONLY these three
# mean "we could not look"; every other code is a finding.
is_network_failure() { [[ "$1" == 6 || "$1" == 7 || "$1" == 28 ]]; }

# --- mode: --verify-result (offline) -------------------------------------------
if [[ "$MODE" == "verify-result" ]]; then
  PIN="$PIN" MAX_AGE="$MAX_AGE" python3 - "$VERIFY_FILE" <<'PY' || exit 1
import datetime, json, os, sys
fail = lambda m: (print(f"mfsa-track.sh: VERIFY FAILED: {m}", file=sys.stderr), sys.exit(1))
try:
    rec = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception as exc:
    fail(f"cannot read the result file: {exc}")
if not isinstance(rec, dict) or rec.get("manifest_kind") != "openbook-pin-currency":
    fail("not an openbook-pin-currency result")
pin = os.environ["PIN"]
if rec.get("status") != "PASS":
    fail(f"status is {rec.get('status')!r}, not PASS")
if rec.get("pin") != pin or rec.get("latest") != pin:
    fail(f"the result is for pin {rec.get('pin')!r} / latest {rec.get('latest')!r}, "
         f"but this checkout pins {pin!r}")
try:
    when = datetime.datetime.strptime(rec["checked_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
except Exception:
    fail("checked_at is missing or malformed")
age = (datetime.datetime.now(datetime.timezone.utc) - when).total_seconds()
if age < -300:
    fail(f"checked_at is {-age:.0f}s in the future")
if age > int(os.environ["MAX_AGE"]):
    fail(f"the result is {age:.0f}s old; the limit is {os.environ['MAX_AGE']}s")
print(f"mfsa-track.sh: verified: a PASS for pin {pin}, {age:.0f}s old.")
PY
  exit 0
fi

# --- mode: --check-pin (HARD gate) -------------------------------------------
if [[ "$MODE" == "check-pin" ]]; then
  info "pin-currency gate: $PRODUCT_DETAILS_URL"
  fetch "$PRODUCT_DETAILS_URL" "$WORK/firefox_versions.json"
  if [[ "$FETCH_RC" -ne 0 ]]; then
    if is_network_failure "$FETCH_RC"; then
      warn "network unavailable (curl exit $FETCH_RC) — the pin was NOT checked."
      no_verdict "curl exit $FETCH_RC"
    fi
    warn "product-details answered with an error (curl exit $FETCH_RC) for $PRODUCT_DETAILS_URL."
    exit 4
  fi
  # Exit 3 is reserved for "data arrived but is not what we expect"; the two
  # sub-cases get distinct diagnostics so the cause is visible in CI logs.
  latest="$(python3 - "$WORK/firefox_versions.json" 2>"$WORK/parse.err" <<'PY'
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8") as fh:
        d = json.load(fh)
except Exception as e:
    print("invalid-json", file=sys.stderr)
    sys.exit(3)
if not isinstance(d, dict):
    print("not-an-object", file=sys.stderr)
    sys.exit(3)
v = d.get("LATEST_FIREFOX_VERSION")
if not isinstance(v, str) or not v:
    print("missing-version", file=sys.stderr)
    sys.exit(3)
print(v)
PY
  )" || {
    case "$(cat "$WORK/parse.err" 2>/dev/null)" in
      invalid-json) warn "the release index is not valid JSON (schema drift)." ;;
      not-an-object) warn "the release index is not a JSON object (schema drift)." ;;
      *) warn "the release index has no LATEST_FIREFOX_VERSION string (schema drift)." ;;
    esac
    exit 3
  }
  info "LATEST_FIREFOX_VERSION = $latest"
  if [[ -n "$RESULT_OUT" ]]; then
    PIN="$PIN" LATEST="$latest" URL="$PRODUCT_DETAILS_URL" python3 - "$WORK/firefox_versions.json" "$RESULT_OUT" <<'PY'
import datetime, hashlib, json, os, sys
raw = open(sys.argv[1], "rb").read()
pin, latest = os.environ["PIN"], os.environ["LATEST"]
rec = {"manifest_kind": "openbook-pin-currency", "schema": 1,
       "pin": pin, "latest": latest, "status": "PASS" if pin == latest else "FAIL",
       "checked_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
       "source": os.environ["URL"], "index_sha256": hashlib.sha256(raw).hexdigest()}
with open(sys.argv[2], "w", encoding="utf-8") as fh:
    json.dump(rec, fh, indent=2, sort_keys=True); fh.write("\n")
PY
  fi
  if [[ "$latest" == "$PIN" ]]; then
    info "PASS: the pin ($PIN) IS the current Firefox stable."
    exit 0
  fi
  echo "::error::OpenBook pins Firefox $PIN but the current stable is $latest — this build is missing that release's security fixes. Re-pin (build/scripts/fetch-verify-upstream.sh) and rebase the patch series (§9, ~1-2 day SLA)." >&2
  warn "PIN NOT CURRENT: pinned $PIN, upstream stable $latest."
  exit 1
fi

# --- mode: report -------------------------------------------------------------
this_year="$(date -u +%Y)"
scan_years=()
for ((i = 0; i < YEARS; i++)); do scan_years+=("$((this_year - i))"); done
info "scanning announce/{${scan_years[*]}} in mozilla/foundation-security-advisories"

urls=()
for y in "${scan_years[@]}"; do
  fetch "$ADVISORY_API/$y" "$WORK/listing-$y.json"
  if [[ "$FETCH_RC" -ne 0 ]]; then
    if is_network_failure "$FETCH_RC"; then
      warn "network unavailable (curl exit $FETCH_RC) — no advisory report was produced."
      no_verdict "curl exit $FETCH_RC"
    fi
    # A missing year directory early in January is normal; anything else is not.
    warn "listing announce/$y failed (curl exit $FETCH_RC) — skipping that year."
    continue
  fi
  # The listing arrived. If it is not the JSON array we expect, that is schema
  # drift (exit 3), not "the feed moved" (4) and not an empty year.
  listed="$(python3 -c '
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8") as fh:
        entries = json.load(fh)
except Exception:
    sys.exit(3)
if not isinstance(entries, list):
    sys.exit(3)
for e in entries:
    if not isinstance(e, dict):
        continue
    n = e.get("name", "")
    if n.startswith("mfsa") and n.endswith(".yml") and e.get("download_url"):
        print(e["download_url"])
' "$WORK/listing-$y.json")" || {
    warn "announce/$y listing is not a JSON array (schema drift)."
    exit 3
  }
  while IFS= read -r u; do [[ -n "$u" ]] && urls+=("$u"); done <<<"$listed"
done

if [[ "${#urls[@]}" -eq 0 ]]; then
  warn "the advisory index listed ZERO mfsa*.yml files — the feed moved or the schema changed."
  warn "this is a real tracking gap, not an all-clear: fix ADVISORY_API in $PROG."
  exit 4
fi
info "advisories to inspect: ${#urls[@]}"

# One curl invocation, connection-reused, writing each body to its own file.
curl_args=()
for u in "${urls[@]}"; do curl_args+=(-o "$WORK/$(basename "$u")" "$u"); done
curl --fail --silent --show-error --location --proto '=https' --max-time 300 \
     -H 'User-Agent: openbook-mfsa-track' "${curl_args[@]}" 2>/dev/null || {
  rc=$?
  if is_network_failure "$rc"; then
    warn "network dropped while fetching advisory bodies (curl exit $rc)."
    no_verdict "curl exit $rc"
  fi
  warn "fetching advisory bodies failed (curl exit $rc) — reporting on what arrived."
}

# Parse the advisory files and select the ones fixed in a Firefox NEWER than the
# pin. The MFSA schema is a tiny, stable YAML shape (announced / impact /
# fixed_in list / title / advisories map of CVE ids), so this reads it directly
# rather than depending on PyYAML being installed on the runner.
PIN="$PIN" OUTPUT_JSON="$OUTPUT_JSON" python3 - "$WORK" <<'PY'
import json, os, re, sys

work = sys.argv[1]
pin = os.environ["PIN"]
as_json = os.environ["OUTPUT_JSON"] == "1"


def ver(s):
    return tuple(int(p) for p in re.findall(r"\d+", s))


def newer(a, b):
    """True when version a is strictly newer than b, padding the shorter one.

    'Firefox 156' from an advisory and the pin '156.0' are the SAME release:
    (156,) padded to (156, 0) is not greater than (156, 0)."""
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)) > b + (0,) * (n - len(b))


pin_v = ver(pin)
# 'Firefox 157' / 'Firefox 157.0.1' only. NOT 'Firefox ESR 140.4' (a different
# train) and not Thunderbird.
FIXED_IN = re.compile(r"^Firefox (\d[\d.]*)$")

parsed = 0
selected = []
for name in sorted(os.listdir(work)):
    if not (name.startswith("mfsa") and name.endswith(".yml")):
        continue
    try:
        text = open(os.path.join(work, name), encoding="utf-8").read()
    except OSError:
        continue
    rec, section, fixed = {}, None, []
    for line in text.splitlines():
        m = re.match(r"^([a-z_]+):\s*(.*)$", line)
        if m:
            section = m.group(1)
            val = m.group(2).strip()
            if section in ("announced", "impact", "title") and val:
                rec[section] = val.strip("'\"")
            continue
        if section == "fixed_in":
            # Both list styles occur in the real feed: items at column 0 and
            # items indented under the key (e.g. mfsa2025-80 "  - Firefox
            # 143.0.3"). Requiring column 0 silently dropped 5 of 194.
            m = re.match(r"^[ \t]*-\s*(.+?)\s*$", line)
            if m:
                fixed.append(m.group(1).strip("'\""))
    if not fixed:
        continue
    parsed += 1
    hits = [f for f in fixed if FIXED_IN.match(f) and newer(ver(FIXED_IN.match(f).group(1)), pin_v)]
    if not hits:
        continue
    # CVE ids are the keys indented under the 'advisories:' map.
    cves = sorted(set(re.findall(r"^\s+(CVE-\d{4}-\d+):", text, re.MULTILINE)))
    selected.append({
        "id": name[:-4],
        "announced": rec.get("announced", "?"),
        "impact": rec.get("impact", "?"),
        "title": rec.get("title", "(no title)"),
        "fixed_in": hits,
        "cve_count": len(cves),
    })

# FAIL CLOSED on schema drift: files were downloaded but none carried a fixed_in
# list, so the parser is reading a shape that no longer exists. Printing
# "0 advisories" here would be a false all-clear on the one signal this tracker
# exists to produce.
if parsed == 0:
    print("mfsa-track.sh: WARN: downloaded advisories but NONE had a parseable "
          "'fixed_in:' list — the schema changed. Fix the parser.", file=sys.stderr)
    sys.exit(3)

if as_json:
    json.dump(selected, sys.stdout, indent=2, sort_keys=True)
    print()
    sys.exit(0)

print(f"mfsa-track.sh: parsed {parsed} advisories; "
      f"{len(selected)} fixed in a Firefox NEWER than the pin {pin}.")
if not selected:
    print(f"mfsa-track.sh: no advisory is fixed after Firefox {pin} — "
          "the pin currently carries every published Firefox security fix.")
    sys.exit(0)
print()
print(f"  {'MFSA':<16} {'ANNOUNCED':<22} {'IMPACT':<9} {'CVEs':>5}  FIXED IN / TITLE")
for a in selected:
    print(f"  {a['id']:<16} {a['announced']:<22} {a['impact']:<9} {a['cve_count']:>5}  "
          f"{', '.join(a['fixed_in'])} — {a['title']}")
print()
print(f"mfsa-track.sh: the CVEs above are NOT in a build pinned to Firefox {pin}. "
      "Re-pin and rebase the patch series (§9, ~1-2 day SLA).")
PY
rc=$?
[[ "$rc" -eq 0 ]] || exit "$rc"

info "done."
