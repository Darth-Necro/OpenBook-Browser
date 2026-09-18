<!-- SPDX-License-Identifier: MPL-2.0 -->

# Accepting a real candidate

Checking OpenBook takes **two** commands, and conflating them is the mistake this
document exists to prevent.

```sh
build/scripts/release-gate.sh                                   # the sources
build/scripts/candidate-acceptance.sh --candidate <artifact>    # a real browser
```

The first tests the layer: settings, packaging logic, extension sources, the
classifier. It runs anywhere, needs no build, and says **nothing** about a
running browser. Every previous OpenBook round reported it in a way that read as
release readiness.

The second takes a built, packaged artifact and runs the checks only that
artifact can answer. It records every result against the artifact's SHA-256, so
`build/scripts/promote.sh` can refuse evidence produced against a different
build.

## What acceptance checks, and why each one needs a real browser

| Gate | Kind | Why it cannot be answered statically |
|---|---|---|
| `release-permissions-invariant` | fixture-integration | The shipped archive's recorded ownership and modes, not the build tree's. |
| `package-identity-and-seal` | fixture-integration | The bytes match the signed whole-tree attestation. |
| `installed-candidate-launch` | installed-candidate | The browser starts as an ordinary user and writes a profile. |
| `runtime-hardening-effective` | installed-candidate | The locked prefs are **in force**, asked of the running process. |
| `installed-extension-activation` | installed-candidate | The first-party add-ons are **active**, not merely present on disk. |
| `independent-egress-capture` | installed-candidate | What the browser actually sends, observed from outside it. |
| `signed-update-n-to-n1` | installed-candidate | An older installed version really upgrades over the signed channel. |

## Two things a run must never conclude

**Do not read locked preferences from a profile's `prefs.js`.** `user.js` values
are merged into the user branch whether or not a pref is locked, so their
presence proves nothing. An early check here concluded "nothing is locked" from
exactly that mistake; the chrome-privileged probe
(`tests/acceptance/marionette_probe.py`) disproved it by asking the running
browser for both the effective value and `prefIsLocked()`.

**Do not read silence as safety.** An observation of a browser that never started
looks identical to a browser that sent nothing. The egress harness once reported
zero connections for every scenario because the subject container had no GTK and
the browser died on startup while the wrapper exited 0. Two controls now guard
this, and both are required:

- a **negative control** — a deliberately leaking subject — proves the collector
  can see DNS, TCP, UDP and IPv6 at all, and
- a **liveness assertion** — the browser must stay up for the whole window and
  write a profile, or the scenario FAILS.

The first proves the collector works. The second proves the subject ran. Either
one alone lets silence be misread.

## Reading the result

Each gate is `PASS`, `FAIL` or `BLOCKED`, with its command, exit code and log
path. **`BLOCKED` is never a pass.** It means the gate could not run and names
the prerequisite; `promote.sh` refuses a blocked mandatory gate exactly as it
refuses a failed one, so an unrunnable gate cannot slip through by staying quiet.

Scenarios that need the browser *driven* rather than merely launched — proxy
failure, reconfiguration, WebRTC, resolver fallback, extension restart, a
consented provider request — are listed in `tests/leak/capture/scenarios.py` as
NOT RUN with the exact prerequisite. They are listed rather than omitted, because
an unlisted scenario reads as one that passed.

## What is still out of reach here

A graphical install on a clean desktop VM, a signed N→N+1 upgrade from a
previously published build, and any *verified* release all need something this
environment does not have: a desktop VM, a prior published candidate, and an
approved signing key on maintainer hardware. They are recorded BLOCKED with the
exact next command, and nothing in the pipeline will treat them as satisfied.
