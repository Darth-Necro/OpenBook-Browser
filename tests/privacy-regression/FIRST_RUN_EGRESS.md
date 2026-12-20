<!-- SPDX-License-Identifier: MPL-2.0 -->

# First-run network-egress test (live, candidate-acceptance)

The static tests in this directory prove the **shipped config** enables no
telemetry endpoint. They cannot prove that a **real running build** makes no
unexpected outbound connection — that requires launching the actual browser and
watching the network. This document specifies that live test, which runs at
**candidate acceptance** (`build/scripts/candidate-acceptance.sh`) against a built
OpenBook artifact, not in CI and not in this repo's static gates (the repo has no
build).

This is the operationalization of CLAUDE.md security invariant #1 ("Zero
telemetry: no unsolicited outbound connections; CI must include first-run egress
tests") and `docs/OpenBook-Browser-Build-Plan.md` §10.

## What it asserts

On the **very first launch** of a fresh profile (the moment Firefox normally
fires telemetry pings, captive-portal probes, Normandy fetches, etc.), OpenBook
must make **no connection that the typed egress policy does not allow**. The
policy is `release/egress-policy.json` (exact protocol, port, host/address,
category and trigger per rule; default deny). This is **not** "zero outbound
connections": the approved security services (certificate revocation, Remote
Settings and its attachment/content-signature hosts, the DoH resolver) may
connect, and a flow to one of them passes only when it matches its rule on every
field. Any connection not attributable to an allowed rule **fails the build**.

Observation validity is part of the assertion: the browser must stay alive for
the whole window and write a profile, and a deliberately leaking negative control
must prove the collector can see DNS, TCP, UDP and IPv6. A capture of a browser
that never started (the original first run of this harness: no GTK, wrapper
exited 0) is **invalid**, never "zero flows".

## Harness design

Run the browser in a controlled network where every egress attempt is observed
and, by default, denied:

1. **Network namespace + sink.** Launch the build inside a dedicated Linux
   network namespace (or a disposable container) whose only route is to a local
   collector. No real upstream connectivity.
2. **Sinkhole DNS + TLS sink.** Point all DNS at a local resolver that logs
   every query and answers with a loopback sink address. Run a TLS-terminating
   sink (mitm-style) on 443/80 that logs SNI + Host + path and never forwards.
   This captures both the intended destination (even for TLS) and the fact that
   a connection was attempted.
3. **Packet-level backstop.** Capture with `tcpdump`/`pcap` (or nftables logging)
   so even a raw socket or QUIC/UDP attempt that bypasses the HTTP sink is seen.
   Include UDP/443 (HTTP/3) and DoH.
4. **Drive first run.** Start the browser with a brand-new profile via Marionette
   (or `--headless` where supported), wait a fixed settle window (e.g. 60s)
   covering startup, idle telemetry timers, and the captive-portal/connectivity
   check windows. Optionally open one `about:` page; do **not** browse the web.
5. **Evaluate against an allowlist.** Collect every observed destination
   (hostname from DNS/SNI/Host, plus IP/port from pcap). Compare to the
   allowlist. **Fail on any connection not explicitly allowed.**

## Allowlist (deny-by-default)

The authoritative allowlist is `release/egress-policy.json`; this section only
summarizes how it is meant to be read. It is **not** empty. Earlier drafts of this
document said the default allowlist was empty and that a bare first run should not
contact the DoH resolver; that contradicted both the policy and the only valid
observation on a built candidate, and was removed.

- **Before a connection mode is chosen: nothing (ADR-0058).** A profile on which
  nobody clicked *Start Browsing* or configured a proxy starts with all traffic
  pointed at a dead loopback proxy, so a bare first run must produce **no packet
  off the machine at all**: no DoH, no Remote Settings, no revocation fetch
  (`release/egress-policy.json` `blocked_until_chosen`; the launch-only capture
  scenarios declare mode `unconfigured`). Not yet observed on a built browser
  with this change. The items below apply only **after normal browsing has been
  chosen**.
- **Startup / background security services** (permitted on a no-navigation run,
  each only on its typed rule, carrying no browsing history): Remote Settings with
  its attachment CDN and content-signature host; certificate revocation (OCSP/CRL);
  and the pinned DoH resolver (`dns.quad9.net`), including its documented bootstrap
  address and QUIC use.
- **DoH, no fallback:** `DNSOverHTTPS.Fallback` is `false` and `network.trr.mode` is 3
  (DoH only), so there is NO plaintext fallback to the system resolver: a first run
  must show no DNS packet at all except DoH to the pinned resolver (in the real
  162.0 candidate capture with no route, only a TCP SYN to `9.9.9.9:443`). Any plaintext DNS
  to any resolver is prohibited; the capture pipeline never declares a DoH-down
  event. (With the previous mode 2 the same capture showed plaintext queries for
  `firefox.settings.services.mozilla.com` to the OS resolvers.)
- **Remote Settings is the only Mozilla host a bare first run may name:** at launch
  it asks the settings host for the server root and the startup bundle, then the
  attachment CDN (`release/egress-policy.json` `remote-settings`).
- **Safe Browsing:** UNAVAILABLE. There is no Google Safe Browsing API key, the
  `google*` provider URLs are cleared at runtime and the features are locked off, so
  an observer must see **no** traffic to its hosts (nor `shavar.services.mozilla.com`);
  seeing any is a finding. (Earlier text here listed it as expected on a bare first
  run; that is only true of a keyed maintainer build.)
- **Feature-triggered exceptions** (must NOT appear on a bare no-navigation run):
  GMP/OpenH264 on WebRTC use. Background add-on update checks (`versioncheck-bg.addons.mozilla.org`) are switched OFF (`extensions.update.enabled` locked false); a manual "Check for updates" is user-initiated.
- **Removed (ADR-0018):** the in-app updater is disabled; any `aus*.mozilla.org`
  contact is a hard failure. Updates ship via the signed package channel.

Everything else — `*.telemetry.mozilla.org`, `normandy.*`, Firefox Accounts/Sync,
Pocket, `detectportal.firefox.com`, `aus*.mozilla.org`, snippets, "what's new",
and any unattributed flow — appearing in the capture is a **hard failure**.

## Evidence status

Only one valid capture has ever been recorded, on a candidate built from the
previous upstream pin: five connections, every one a security service, with a
negative control. Its raw captures were not retained. It is historical and is
**not** evidence for the current pin; the gate is NOT_RUN there.

## Relationship to the static tests

| Test | Layer | Runs |
|---|---|---|
| `test_no_telemetry_endpoints.py` | config (cfg + policies) | now, every push |
| `test_autoconfig_hardening.py` | config (cfg prefs/locks) | now, every push |
| **first-run egress (this doc)** | running build | CI, against a built artifact |

The static tests are the fast tripwire that prevents a config regression from
ever reaching a build; the live egress test is the ground truth for what the built
browser actually sends on first run (approved services only, nothing else).

## Implementation note (TODO — build host)

This harness requires a built OpenBook binary and elevated networking
(namespaces / nft / pcap), so it lives in the CI pipeline (`ci/`) and the
`tests/leak/` harness alongside the §6 leak tests, not in this stdlib-only
directory. Wire it into the Phase 1 acceptance gate
(`docs/OpenBook-Browser-Build-Plan.md` §12, Phase 1: "privacy suite green").
