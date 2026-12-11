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
| `package-identity-and-seal` | fixture-integration | The bytes match the signed whole-tree attestation (see below for the stripped members). |
| `installed-candidate-launch` | installed-candidate | The browser starts as an ordinary user and writes a profile. |
| `runtime-hardening-effective` | installed-candidate | The locked prefs are **in force**, asked of the running process. |
| `installed-extension-activation` | installed-candidate | The first-party add-ons are **active**, not merely present on disk. |
| `independent-egress-capture` | installed-candidate | What the browser actually sends, observed from outside it. |
| `signed-update-n-to-n1` | installed-candidate | An older installed version really upgrades over the signed channel. |

`signed-update-n-to-n1` is the one gate this command cannot run itself: it needs
a second, already published build. Its result is produced by
`build/scripts/signed_update_evidence.py run` and handed over with
`--signed-update-evidence <file>`. The command validates that document — gate,
evidence kind, producer, this candidate's SHA-256, age, every required case, and
that the predecessor is a promoted release — and writes the gate's single
record: `PASS`; `BLOCKED` when no evidence is given or it is only a fixture
rehearsal; `FAIL` when the evidence is rejected or reports a failed case.

## Why the stripped binaries are bound by build-id, not by hash

`mach package` strips the launcher and `libxul.so`, so the bytes in the package
are not the bytes the build attestation sealed. On the real 156.0 build the
launcher goes from 727,616 to 578,512 bytes. A hash comparison therefore rejects
a correct package, and **exempting those members instead leaves the two largest
and most security-relevant files bound to nothing** — which is how an unrelated
executable once passed as the browser.

The binding that survives the transformation is the GNU build-id: the linker
computes it over the linked image and `strip` preserves it byte-for-byte. The
attestation records it for every ELF member and the packager compares it.

Three consequences a maintainer needs to know:

- An attestation produced before build-ids were recorded **cannot** bind a
  stripped member, so the packager refuses it rather than exempting it. Rebuild
  the attestation; do not work around the refusal.
- A build-id binds the linked image, not the source. Tying the image back to the
  source is the reproducibility check's job (`ci/repro-diff.sh`), which is a
  separate gate and is not satisfied by this one.
- The AutoConfig loader is **not** exempt. `mach package` packs it into
  `omni.ja` verbatim, so it is extracted from the container and bound by hash
  like any other member.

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

The command's exit status says the same thing, so a script cannot mistake an
unfinished run for an accepted candidate. The report is written **first**, for
every one of these outcomes, and records the outcome in `outcome` / `exit_code`:

| Exit | Outcome | Meaning |
|---|---|---|
| `0` | `COMPLETE` | Every gate is `PASS` for this exact artifact. |
| `1` | `FAILED` | At least one gate `FAIL`ed; none is `BLOCKED`. |
| `4` | `INCOMPLETE` | Nothing failed, but at least one gate is `BLOCKED`. Not a pass. |
| `5` | `FAILED+INCOMPLETE` | At least one `FAIL` and at least one `BLOCKED`. |
| `6` | — | The report could not be written (reason on stderr). |
| `2`, `3` | — | Usage error; an input that could not be used. No gate ran, so there is no report. |

The codes are a bit set (`1` = failed, `4` = incomplete), so `rc & 1` always
means "a gate failed" and any non-zero status means "do not promote". Before
this contract the command returned `0` whenever nothing had failed, which made a
run in which every runtime gate was `BLOCKED` indistinguishable from a pass to a
caller that looked only at the status. When the contract was introduced nothing
in this repository's scripts or CI workflows called the command and branched on
its status, so the only callers to update were the documents and
`tests/release/test_candidate_acceptance.py`, which pins all four outcomes. The
one workflow that now runs it (next section) makes the job's result this status.

### Running it on a GitHub-hosted runner (evidence only)

`.github/workflows/hosted-candidate-acceptance.yml` builds a Linux x64 candidate
on a standard hosted runner and runs this command on it. It exists because the
only build host so far has no IPv6, so `independent-egress-capture` and
`proxy-live-leak-capture` could not produce evidence there (ADR-0051). **It has
not been run yet: treat every runner-specific step as unverified until it has.**

To run it: on GitHub, **Actions → "Hosted candidate acceptance (evidence only,
not promotable)" → Run workflow**, choose the branch, leave
`build_without_ipv6` off. It never starts by itself. Expect a few hours.

How to read the result:

- **The candidate is not promotable, whatever the result.** It is signed with a
  disposable key generated inside the job; the archive is not uploaded.
- **Red is the expected colour.** The job's result is this command's exit
  status. `signed-update-n-to-n1` needs a previously published signed build, so
  the best possible outcome today is exit `4` (`INCOMPLETE`), which fails the
  job. Read the summary, not the colour.
- **The run summary** has, in order: the runner's CPUs, memory and free disk;
  the IPv6 preflight (kernel, a container on Docker's default bridge, an IPv6
  packet between two containers); then every mandatory gate with its status,
  and what the two IPv6-dependent gates observed. A gate that did not run is
  listed `BLOCKED` with the reason, including every gate when the run stopped
  before acceptance.
- **Stopped at the preflight** ("no IPv6" or "undetermined") means the runner
  cannot exercise the IPv6 gates; nothing was built. Setting
  `build_without_ipv6` builds anyway and reproduces the container host's result.
- **Stopped at the disk check** means the runner had less than 25 GB free after
  cleanup; the table shows what it had.
- **The artifact** `hosted-candidate-acceptance-<run>-<attempt>` (kept 7 days)
  holds `acceptance.json`, its `<artifact>.acceptance-evidence/` directory as
  described below, `candidate.sha256`, `build-log-tail.txt`, the preflight log
  and `hosted-run.json`, which restates the disposable key and the
  not-promotable status next to the report.

### Where the evidence is kept

The work directory is removed when the command ends. Before that, the gate logs
and everything the egress observer wrote — packet captures, structured verdicts
and the deliberate-leak control that proves the collector can see traffic — are
copied next to the report:

```
<artifact>.acceptance.json                               # the report (latest run)
<artifact>.acceptance-evidence/<candidate sha256>/<run id>/
    acceptance.json      # this run's own copy of the report
    MANIFEST.json        # every file with its SHA-256, bound to the candidate hash
    logs/                # one log per gate
    egress/              # verdicts.json, <scenario>/capture.pcap, negative-control/…
```

Every run gets its own `<run id>` directory, built under a temporary name and
renamed into place. Nothing an earlier run kept is deleted or overwritten, so a
failed rerun leaves the previous evidence readable. The report's `log` fields,
the egress gate's `evidence` list and the top-level `evidence.files` are paths
**relative to the directory containing the report**, each with a SHA-256, so the
report and its evidence directory can be moved together. If the copy fails, or
the observer reports a clean run but leaves no verdict, capture or control file
to keep, `evidence.status` is `NOT-RETAINED` or `INCOMPLETE` with the reason, the
exit status has the failed bit set, and `promote.sh` refuses the report. (The
old location, `<artifact>.acceptance-logs/`, held only the logs and was deleted
and rewritten by every run; it is no longer written.)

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
