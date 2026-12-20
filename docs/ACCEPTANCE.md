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
| `proxy-live-leak-capture` | installed-candidate | DNS / WebRTC / IPv6 / direct-bypass behaviour of the retained proxy-manager, as packets, in an installed browser. |
| `ai-provider-integration` | installed-candidate | The retained ai-sidebar's provider and permission flow in an installed browser, off by default. |
| `component-gates` | unit / fixture-integration | The offline component suite, bound to the candidate's source identity (not a statement about a running browser). |

All ten are mandatory (`release/mandatory-gates.json`). Exit contract of `candidate-acceptance.sh`:
0 only if every gate is PASS; 1 if any gate FAILED; 77 if nothing failed but at least one gate is
BLOCKED. NOT_RUN is never a pass.

`proxy-live-leak-capture` and `ai-provider-integration` are produced by
`tests/acceptance/proxy_leak_gate.py` and `tests/acceptance/ai_provider_gate.py`
(ADR-0057), which `candidate-acceptance.sh` runs for every gate the scope manifest
names. They need Docker, root and `nsenter` on the acceptance host; without them, or
without a harness or a browser binary, the row is BLOCKED and names the prerequisite.
Neither has been run against a candidate built from the current tree: both rows in
`release/evidence-manifest.json` are NOT_RUN.

Who runs what (ADR-0060). The launch and probe gates are "starts as an ordinary user"; the
two harnesses need root. Both hold whoever starts the command. Started as an ordinary user
(the hosted runner), the browser gates run as that user. Each harness is run through
`sudo -n` only when `OPENBOOK_ACCEPTANCE_SUDO=1` is set and passwordless sudo works, its
evidence handed back to the invoking user; the hosted workflow sets it. Root is never taken
silently: without the variable (or without sudo) nothing is escalated and the harness
reports the missing root. Started as root, each harness runs as root and the browser gates
drop to uid 65534 (`setpriv`; `OPENBOOK_ACCEPTANCE_UID` overrides the uid,
`OPENBOOK_ACCEPTANCE_SETPRIV` the tool). If privileges cannot be dropped those rows are
BLOCKED; a root launch is never recorded as an ordinary-user launch. Each browser row records
the uid it started as, and each harness row says when it ran as root through `sudo -n`. The
checkout and the extraction directory must be readable by that uid, or the rows are BLOCKED
saying so.

Each run keeps its logs, captures and verdicts in its own directory,
`<archive>.acceptance-logs/<UTC>-<sha12>/` beside the report, and never removes an
earlier run's. Rows name their log relative to the report, and the report records
`evidence_retention`. If the evidence cannot be copied there, no row stays PASS and the
exit status is not 0.

`package-identity-and-seal` runs `verify_payload.py` on the unpacked tree without the
build attestation (a packaged tree never matches the build-output seal member for
member), then checks the attestation's signature, version, upstream and release-grade
completeness, and the archive against the signed package seal pinned to it.

## Running it on a GitHub-hosted runner (evidence only)

`.github/workflows/hosted-candidate-acceptance.yml` builds a Linux x64 candidate on a standard
hosted runner and runs `candidate-acceptance.sh` on it (ADR-0059). It exists because the only build
host used so far has a kernel without IPv6: the egress observer's negative control cannot show an
IPv6 packet there, so `independent-egress-capture` FAILs on every candidate before the browser is
looked at. **The workflow has not been run. Treat every runner-specific step as unverified until it
has.**

To run it: on GitHub, **Actions, "Hosted candidate acceptance (evidence only, not promotable)", Run
workflow**, choose the branch, leave `build_without_ipv6` off. It never starts by itself. Expect
two to three hours of one standard runner.

How to read the result:

- **The candidate is not promotable, whatever the result.** It is signed with a one-day key
  generated inside the job (`ci/disposable-signing-key.sh`). The private key is discarded with the
  runner and the archive is not uploaded. Nothing in the seal itself marks the key as disposable:
  what keeps the candidate out of the channel is that it does not exist after the run and that
  promotion needs the maintainer's key.
- **Red is the expected colour.** The job's result is the command's exit status. Today the best
  possible status is `77`: `signed-update-n-to-n1` needs a previously published signed build.
  `independent-egress-capture` can pass on a host with IPv6, root and Docker, where the observer
  also operates the browser through the eight driven scenarios (ADR-0069); where it cannot run
  them the gate is BLOCKED and says what is missing (ADR-0047). What the run can show is whether
  the egress gate moves from FAIL (collector blind to IPv6) to PASS (control passed, every
  scenario observed and every flow allowed) or BLOCKED. Read the summary, not the colour.
- **The run summary** has, in order: the runner's CPUs, memory and free disk; the IPv6 preflight
  (kernel, a container on Docker's default bridge, an IPv6 packet between two containers); the
  observer's negative control run on its own before the build; then every gate promotion requires
  (`release/mandatory-gates.json` plus the scope manifest's acceptance gates) with its status, and
  what the negative control saw during acceptance. A required gate with no row in the report is
  listed `BLOCKED` with the reason, including every gate when the run stopped before acceptance.
  If the command ever exits `0` while a required gate has no row, the job still ends `77`.
- **Stopped at the preflight or the capture self-test** means the runner cannot exercise the
  IPv6-dependent capture; nothing was built. Setting `build_without_ipv6` builds anyway and
  reproduces the container host's result.
- **Stopped at the disk check** means the runner had less than 25 GB free after cleanup; the table
  shows what it had.
- **The artifact** `hosted-candidate-acceptance-<run>-<attempt>` (kept 7 days) holds
  `acceptance.json`, its `<archive>.acceptance-logs/` directory (the egress capture is under
  `egress-evidence/` there), the candidate's manifest, package seal and SHA-256, the source-chain
  records, `build-log-tail.txt`, the preflight logs and `hosted-run.json`, which restates the
  disposable key and the not-promotable status next to the report.

## Why the stripped binaries are bound by build-id, not by hash

`mach package` strips the launcher and `libxul.so`, so the bytes in the package
are not the bytes the build attestation sealed. On the real previous-pin build the
launcher went from 727,616 to 578,512 bytes (a measurement on the previous-pin build; historical, not repeated on the current pin). A hash comparison therefore rejects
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

## A probe that drives the browser can change what it reports

**Do not read prefs from a Marionette-driven browser unless Marionette's own
preference list is off.** On Firefox 162 Marionette rewrites a long list of
default-branch prefs at startup (`remote/shared/RecommendedPreferences.sys.mjs`):
`browser.safebrowsing.{malware,phishing,downloads,blockedURIs}.enabled=false`,
`extensions.update.enabled=false`, `extensions.update.url` and
`services.settings.server` to dummy values, and more. Every earlier probe result
in this repository was read that way. The cost was concrete: the documents said
"Firefox switches Safe Browsing off by itself" (the shipped browser reported it
TRUE and unlocked), and an add-on update check that asks Mozilla about the first-party
add-ons every day read as already off (the shipped value is TRUE). The probe now
launches the browser with `remote.prefs.recommended=false` in `user.js`, sets the
required environment variable `MOZ_REMOTE_ALLOW_SYSTEM_ACCESS=1` (the
`-remote-allow-system-access` flag does not exist on 162), and refuses to pass any
expectation if `remote.prefs.recommended.applied` reads true. The probe still
measures the add-on and policy state of a browser that was started with a
Marionette port; it is not packet evidence.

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
the browser died on startup while the wrapper exited 0. That first observation was
**invalid**, not a "zero flows" result; the later valid run on the previous-pin
candidate saw five security-service connections (encrypted DNS, Remote Settings
delivery and its content-signature chain). Raw captures were not retained, and none
of it is acceptance evidence for the current pin. Two controls now guard
this, and both are required:

- a **negative control** — a deliberately leaking subject — proves the collector
  can see DNS, TCP, UDP and IPv6 at all, and
- a **liveness assertion** — the browser must stay up for the whole window and
  write a profile, or the scenario FAILS.

The first proves the collector works. The second proves the subject ran. Either
one alone lets silence be misread.

## Result contract adoption (what actually emits `result-contract.json`)

`tests/lib/result_contract.py` defines PASS / FAIL / BLOCKED / SKIP, the exit codes
(0 / 1 / 77) and a validator. THREE runners emit the document
(`result-contract.json` in their evidence directory):
`tests/leak/netns_egress_observer.py`, and the two extension gate harnesses
`tests/acceptance/proxy_leak_gate.py` and `tests/acceptance/ai_provider_gate.py`
(one control per sub-check; `candidate-acceptance.sh` validates the document before it
records PASS). Every other runner (`release-gate.sh`, `candidate-acceptance.sh`, the
Python test scripts, `marionette_probe.py`) speaks only the exit-code convention
`0 pass / 1 fail / 77 blocked`; the gate wrappers map 77 to BLOCKED and never to a
pass, and candidate-acceptance.sh exits 0 only when EVERY gate passed (77 when
nothing failed but a gate is BLOCKED). Nothing here claims a unified machine-readable
result across runners. The validator rejects a PASS with passed != executed, a FAIL
with no reason, duplicate control ids, an installed-candidate PASS with no candidate
hash and hashed log, and a set that never reports an `expected` required control.

## Egress observer: limits kept on purpose

An allow rule needs the destination NAME and ADDRESS to agree when the rule pins both
(the DoH resolver rule does), and a flow whose first bytes the capture cannot read
(non-TLS data, a hello that names nothing, a hello cut by a capture gap, UDP/443 that
is not shaped like a QUIC Initial, a TCP header whose options hide bytes) is never
allowed by address alone. Documented limits that remain:
* a rule that pins HOSTS only (remote-settings, safe-browsing) cannot bind the
  address to the name: under DoH the resolution is invisible and a TLS 1.3 certificate
  is encrypted, so an allowed SNI sent to an unrelated address is judged on the name;
* a QUIC Initial to the pinned resolver is checked for SHAPE only (it is not decrypted);
* bytes the browser sends after a ClientHello are not inspected;
* a UDP datagram seen first from the remote is treated as remote-initiated unless the
  subject answers it with a DNS query, a hello, or a datagram to port 80/443/853;
* direction for a TCP connection with no SYN captured is "the subject opened it" (fail
  closed: the subject's data is judged, not set aside);
* a middle of the capture dropped with honest kernel counters is undetectable (the end
  canary bounds the tail only).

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

## Historical results are not current-pin results

The installed-browser results recorded before remediation (the first-run capture, the dead-pref
sweep, the extension-scope observation) were produced on a Firefox 156 candidate; none applies to
the current pin either. Observations on the first 162.0 candidate (previous pin; compiled once from repository
704446c; its extension XPIs predate the current sources and it is being rebuilt) are listed in
`docs/remediation/ledger.json` and `docs/remediation/STATUS.md` with their evidence paths. They are
observations of that pre-wave candidate: not a release, not a PASS of any gate, and to be repeated on
the rebuilt candidate. Nothing is carried forward as a pass.

## Approved services are not "zero connections"

The egress gate's verdict is "every observed connection matches an allowed rule on all typed fields"
(`release/egress-policy.json`), not "no connections". A first-run capture that shows approved
security-service flows (revocation, Remote Settings, the DoH resolver) is judged flow by flow against
the policy, but the GATE cannot reach PASS from a partial observation (ADR-0047): it passes only when
every scenario ran, the launch scenarios and the eight that operate the browser
(`tests/leak/driven_scenarios.py`, ADR-0069: proxy failure and reconfiguration, WebRTC, normal-mode idle,
start-up window with a URL, resolver fallback, extension restart, a consented provider request). The driven
scenarios need root, Docker with the egress images and an installed browser tree; on a host without them the
run is BLOCKED and names what is missing, and the negative control still needs a host that can capture IPv6.
A scenario that shows a prohibited category or an unattributed flow FAILS. Do not write or accept "zero
routable flows" as a result; that summary is wrong.

## What is still out of reach here

A graphical install on a clean desktop VM, a signed N→N+1 upgrade from a
previously published build, and any *verified* release all need something this
environment does not have: a desktop VM, a prior published candidate, and an
approved signing key on maintainer hardware. They are recorded BLOCKED with the
exact next command, and nothing in the pipeline will treat them as satisfied.
