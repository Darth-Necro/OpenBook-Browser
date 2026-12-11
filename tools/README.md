<!-- SPDX-License-Identifier: MPL-2.0 -->

# Tools

Two development helpers. Neither ships in the browser or the extensions.

## `tsrun/`: dependency-free TypeScript test runner

Runs the real extension sources in `extensions/*/` through `node:test`, using Node's
type transformation and a loader hook. No `npm ci` is needed.

```bash
tools/tsrun/run.sh extensions/proxy-manager/nodetests/*.nodetest.ts \
                   extensions/ai-sidebar/nodetests/*.nodetest.ts
```

- `run.sh` execs `node --experimental-transform-types --no-warnings --test-force-exit --import register.mjs --test`, with the arguments you pass.
- `resolve-hook.mjs` maps a relative `./foo.js` import to `./foo.ts` when that file exists. The sources write `.js` specifiers so that `tsc` output resolves.
- CI runs this in the `node-logic-tests` job of `ci.yml` and `release.yml`. The Jest suites under `extensions/*/src/__tests__/` run in the extension jobs after `npm ci`. This path exists so the regressions stay enforced when the npm registry is unavailable.
- Node 22 is the pinned runtime.

## `gate-deps/`: locked parser for the offline gates

A minimal npm root whose only dependency is `es-module-lexer` (pinned to 2.3.2). The
Python gate `tests/install-upgrade/test_component_assembly.py` uses it to prove the
packaging dependency closure of each extension, with a real JavaScript parser.

```bash
npm ci --prefix tools/gate-deps
```

- It never ships. Its `node_modules/` is git-ignored.
- Without it, the gate exits 77 (SKIP), and a SKIP is not a pass.
- CI bootstraps it before the Python gates (`ci.yml`, `release.yml`). Dependabot updates it monthly, and it ignores semver-major bumps.
