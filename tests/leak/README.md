<!-- SPDX-License-Identifier: MPL-2.0 -->

# `tests/leak/` — proxy/VPN leak harness (Build Plan §6)

The proxy/VPN manager is only real if **all four** leak controls hold; with any
one missing it is "theater" (§6). This directory has two **offline gates** that
run in CI today and a documented **live harness** that runs the real browser.

## The four mandatory leak controls (§6)

1. **WebRTC** — disable, or force through the proxy; ICE candidates must never
   expose the real IP.
2. **DNS** — resolve through the proxy/tunnel (`network.proxy.socks_remote_dns=true`)
   and/or DoH (`network.trr.mode`); never let the OS resolver bypass it.
3. **IPv6** — ensure the tunnel covers IPv6, or disable IPv6 when the tunnel is
   v4-only. (Tunnel-state-dependent, like WebRTC — may be enforced by
   `proxy-manager`.)
4. **Fail-closed** — if the proxy/tunnel drops, **block** traffic; never silently
   go direct.

## Offline gates (run in CI now)

### `failclosed_sim.py` — control #4, deterministic, no external network

A self-contained simulation. It binds two local TCP listeners on `127.0.0.1`:

- a **direct-internet sink** that counts inbound connections (a stand-in for "the
  open internet you would reach if you bypassed the proxy"), and
- a **proxy/tunnel** listener that we can bring up or tear down.

It then exercises a `FailClosedClient` that routes only through the proxy:

- **Case A (tunnel up):** the request is served by the proxy; the direct sink
  stays at **zero** connections.
- **Case B (tunnel down):** every request is **blocked**; the direct sink stays at
  **zero** new connections — proving no silent direct fallback.
- **Case C (negative control):** a deliberately **fail-open** client *does* reach
  the sink and increments its counter — proving the harness can actually observe
  a leak, so Case B's assertions are meaningful and not vacuous.

```sh
python3 tests/leak/failclosed_sim.py     # exits 0 on success
```

This proves the fail-closed **logic** deterministically and offline. It does not
prove the *browser* fails closed — that is the live harness below.

### `leak_assertions.py` — static config gate for all four controls

Reads the settings layer and the proxy-manager extension and asserts the four
controls are *configured*. Inputs are produced by other tracks:

- `config/autoconfig/openbook.cfg`
- `config/policies/policies.json`
- `extensions/proxy-manager/` source

Resolution policy per control:

- satisfied by **any** present source → **PASS**;
- satisfied by **none**, and the source that owns it has **not landed** → **SKIP**
  with a clear message (e.g. IPv6 and WebRTC enforcement legitimately live in
  `proxy-manager`, whose enable/disable decision depends on tunnel state);
- satisfied by **none**, and the owning source **has** landed content → **FAIL**
  (a real, complete gap before release).

Assertions are **tolerant** for the WebRTC/DNS/IPv6 controls (they search for the
relevant keys/intent, not exact values) so they survive reasonable changes by the
other tracks — each is backstopped by an exact-value pin in
`tests/privacy-regression/test_autoconfig_hardening.py`.

The **fail-closed control (#4)** is NOT a tolerant word-grep: `leak_assertions.py`
now asserts the load-bearing *structure* of `proxy-manager/src/proxy.ts` (the
`BLACKHOLE_PROXY` endpoint is a non-direct SOCKS proxy with `proxyDNS:true`, and
`resolveProxyInfo` routes a cancelled decision to it via `decideRequest`, never
`direct`). The **behavioral authority** for control #4 is the jest suite
(`proxy-manager/src/__tests__/proxy.test.ts` and `failclosed.test.ts`), which
exercises the actual decision function; the static gate points at it and fails if
it is missing. (Earlier this gate merely grepped for the strings "fail-closed"
and "decideRequest", which the file's own comments/identifiers satisfied even if
the code were flipped to fail open — that hole is closed.)

```sh
python3 tests/leak/leak_assertions.py    # exits 0 on pass or graceful skip
```

Both files expose `test_*` functions and are pytest-discoverable
(`pytest tests/leak/`) as well as runnable directly with `python3`.

## The live harness (runtime gate — documented, runs on a real build)

The offline gates above cannot prove the *browser engine* obeys the controls;
that requires driving the real OpenBook build. The live harness (run on a build
host / CI runner that has produced an OpenBook binary) does the following:

1. **Controlled environment.** Stand up:
   - a **SOCKS5/HTTP proxy** under test control that logs every connection, and
   - a **sinkhole / blackhole** for the "direct" path: a DNS server that answers
     with controlled addresses and a packet filter (e.g. `iptables`/`nftables` or
     a network namespace) that captures or drops any packet that tries to leave
     by a route other than the proxy. Anything that reaches the sinkhole is a
     leak.
2. **Drive the browser** with **Marionette** or **Playwright-Firefox** against a
   throwaway profile configured to use the test proxy via `proxy-manager`.
3. **Assert per vector:**
   - **WebRTC:** load a page that creates an `RTCPeerConnection` and gathers ICE
     candidates; assert no candidate exposes a real local/public IP (only
     proxy-safe / mDNS-obfuscated candidates), or that WebRTC is disabled.
   - **DNS:** trigger navigations/lookups; assert **all** DNS egress is observed
     at the proxy/DoH endpoint and **none** at the OS resolver / sinkhole.
   - **IPv6:** repeat on a dual-stack host; assert no IPv6 traffic escapes the
     tunnel (either it is carried by the tunnel or v6 is disabled).
   - **Fail-closed:** with traffic flowing through the proxy, **kill the proxy**
     mid-session and assert subsequent requests are **blocked** (no packet reaches
     the sinkhole) — the live analogue of `failclosed_sim.py` Case B.
4. **Egress capture as ground truth.** A packet capture on every non-proxy
   interface must show **zero** unexpected outbound packets across the whole run
   (ties into the §10 first-run egress test).

The harness fails the build on any escaped packet on any vector. Until that
infrastructure runs in CI, `failclosed_sim.py` (logic) and `leak_assertions.py`
(configuration) are the enforced gates.

## Destructive-work note

The live harness manipulates packet filters / network namespaces and must run in
a **disposable VM/container against a throwaway profile**, never the developer
host (CLAUDE.md invariant #7).

## Capture validity and result states (stream D2)

The egress observer (`netns_egress_observer.py`, `capture/`) has three outcomes per
scenario and per run, kept apart on purpose:

| Outcome | Meaning | Exit |
| --- | --- | --- |
| `PASS` | sound AND complete capture (this scenario's canary at both ends of the window, no drops, no truncation, no undecoded traffic), the browser ran to completion, every flow allowed | 0 |
| `FAIL` | a prohibited or unattributed flow, an invalid capture (missing, zero-byte, malformed header, unsupported link type, collector crash, parser crash, canary absent), or a browser that did not do what the scenario says | 1 |
| `BLOCKED` | nothing provably wrong but the capture may be incomplete (kernel drops, snaplen truncation, a partial packet record, collector statistics unavailable): no verdict is possible | 77 |

`FAIL` dominates `BLOCKED`. A run with no browser supplied is `BLOCKED`.

Completeness is judged from tcpdump's own account: "packets received by filter" must not exceed
"captured" plus "dropped by kernel" (`received-exceeds-captured`, `BLOCKED`). One term is added to that
sum: with `tcpdump -i any`, libpcap discards the outgoing copy of every loopback frame after the kernel has
counted it, so a capture holding N loopback frames shows N more received than captured. The harness reads N
back from the written capture (`pcap.count_loopback_records`) and excuses exactly that many, nothing more;
an unreadable capture excuses none. Measured on real captures: received - captured - dropped equalled the
loopback frame count in all five (ADR-0065).

How a launch scenario stops the browser (ADR-0066): through Marionette, not SIGTERM. Gecko answers SIGTERM
by releasing the profile lock and dying BY the signal within a fraction of a second (exit status 143, no
shutdown sequence), so "exit 0 within 30 s" can never be met that way. The scenario launches with `-marionette`
(loopback, inside the observed namespace; `remote.prefs.recommended` false so the browser keeps the
preferences it ships with), opens a session and sends `Marionette:Quit` with `eForceQuit`, then requires exit
0 within 30 s; a browser that cannot be asked, one that keeps running, and one that exits non-zero all FAIL
(exit 22). The AI scenario reads the three AI preferences from the running browser and requires each to be
locked at its blocked/false value (exit 24): a clean shutdown persists the profile's inert `user.js` values
of locked preferences into prefs.js, so the persisted file says nothing about what the browser uses.
`result-contract.json` in the evidence directory is the machine-readable form
(`tests/lib/result_contract.py`: PASS/FAIL/BLOCKED/SKIP, counts, prerequisites,
evidence kind, command, identity, log references). The eight scenarios that operate the
browser (proxy failure, WebRTC, ...; ADR-0069) are required rows. Where root, Docker or the
egress images are missing they are listed as required and not run and the run is `BLOCKED`
with the reason; they are never `SKIP`. This is the ONLY runner that emits the
contract document; the other runners use the 0/1/77 exit convention (docs/ACCEPTANCE.md,
"Result contract adoption").

Attribution is per connection (5-tuple, direction, lifecycle): a connection is named
only by its own ClientHello SNI or by a DNS answer to a question this subject asked
that arrived BEFORE the connection and had not expired; a connection that reuses a
closed connection's ports inherits nothing; absence of a name is `unattributed`.
Nothing is exempt by default; an exemption pins address + direction + protocol + port.

Evidence directories hold `capture.pcap`, `collector.log`, `subject.*.log`,
`capture-analysis.json`, `flows.json`, `local-flows.json` and `verdicts.json`, with
relative, sha256-bound references, so they stay valid when copied.

Regressions: `test_capture_validity.py` (fast, adversarial), `test_detector_mutations.py`
(breaks each detector in a scratch copy and requires a test to notice), the
scripted-fake-docker `test_egress_observer_logic.py` (60-80 s), and
`test_driven_scenarios_logic.py` (the driven scenarios' verdict logic, no Docker).

## Driven scenarios (ADR-0069)

`driven_scenarios.py` operates the browser in its own watched namespace per scenario (own throwaway profile,
own capture) and records a run record: phases with wall-clock spans, per-step observations, the fixtures' event
log. `capture/driven.py` judges it. Every captured flow is classified by the one repository classifier, in the
mode of the phase it started in: `unconfigured` (nothing may leave), `proxy-active` (only the proxy endpoint),
`normal` (policy services, DoH, harness-navigated origins), `transition` (either neighbour's rule), `control`
(the harness's own datagram, which the capture and the fixture must both see) and `block-then-normal` (a relaunch,
split at the last attempt at the start-up block; none captured is BLOCKED, never PASS). A flow outside every
phase is judged `unconfigured`. The eight: `proxy-failure-failclosed`, `proxy-reconfiguration`, `webrtc-leak`,
`normal-mode-background-egress`, `startup-window-with-url`, `resolver-fallback`, `extension-restart-crash`,
`consented-provider-request`. Diagnostic use, as root with Docker and the egress images:

    sudo python3 tests/leak/driven_scenarios.py --binary <install-root> --out <dir> [--scenario <id>|all]

Exit 0 PASS, 1 FAIL, 77 BLOCKED. A diagnostic run is not gate evidence: the gate runs them through
`netns_egress_observer.py`, after its negative control, on a host that can capture IPv6.
