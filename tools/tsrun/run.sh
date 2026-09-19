#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Dev-only, dependency-free TypeScript test runner. Runs the real extension .ts
# sources under node:test via Node's built-in type stripping + a .js->.ts
# resolution hook (tools/tsrun/). This is a corroborating regression path that
# needs NO npm install (the locked Jest suite needs `npm ci` and is the
# authoritative CI gate); it lets the R4-04/R4-06/R4-07 behavior tests run in
# environments where the npm registry is unavailable.
#
# Usage: tools/tsrun/run.sh <test-file.ts> [more.ts ...]
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"

if ! command -v node >/dev/null 2>&1; then
  echo "tsrun: node not found" >&2
  exit 2
fi
if [[ $# -lt 1 ]]; then
  echo "usage: run.sh <test-file.ts> [...]" >&2
  exit 2
fi

# --experimental-transform-types (not strip-only): the sources use TypeScript
# parameter properties (constructor(private x)) and other transform-requiring
# forms that strip-only mode rejects. transform-types compiles them in-process.
# --test-force-exit: some suites import the extension background module, which
# starts a setInterval probe loop that would otherwise keep the process alive
# after all tests finish. Force a clean exit once tests complete.
exec node \
  --experimental-transform-types \
  --no-warnings \
  --test-force-exit \
  --import "$SCRIPT_DIR/register.mjs" \
  --test "$@"
