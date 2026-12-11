<!-- SPDX-License-Identifier: MPL-2.0 -->
# Protected mode: what it is, and where it stops

This document exists because the proxy-manager extension is easy to over-read.
It implements a careful fail-closed state machine, and that machine is real and
tested — but it runs *inside a WebExtension*, and a WebExtension is not a
security boundary against the browser that hosts it. This page states exactly
what is enforced, by whom, and when, so nothing downstream (README, release
notes, UI copy) claims more.

**OpenBook does not provide packet-level privacy.** It provides a fail-closed
routing gate inside the browser plus a browser-level hardening layer. Traffic
from anything other than this browser is entirely unaffected.

## The three layers, and which one is load-bearing

| Layer | Mechanism | Active when | Survives the extension being removed? |
|---|---|---|---|
| Pref hardening | `openbook.cfg` + `defaults/pref/autoconfig.js` | from the first line of browser startup | **yes** |
| Policy | `distribution/policies.json` | policy engine init, before any content loads | **yes** |
| Fail-closed routing gate | `proxy-manager` extension | only once its background page has run | **no** |

Only the first two are browser-level. The routing gate — the kill switch, the
health probe, the WebRTC revocation, the blackhole route — is the third layer,
and it exists only while the extension is loaded and enabled.

## What is enforced BEFORE the extension's listeners register

Inside the extension: **nothing.** This is the honest answer and it should not
be softened.

`background.html` loads the background script as `<script type="module">`.
Module scripts are deferred: the extension's `browser.webRequest.onBeforeRequest`
and `browser.proxy.onRequest` listeners are registered when that module is
evaluated, which is after the browser has started, after the profile is open,
and after the add-on manager has decided to enable the add-on. Any request the
browser issues before that point — and the browser does issue some on its own —
passes through no OpenBook routing logic at all.

What *does* cover that window is the first two layers, which is why they carry
the settings that must never have a gap:

- `network.proxy.failover_direct = false` (locked) — Firefox must never silently
  fall back to a direct connection when a configured proxy is unreachable. This
  is the one pref that makes "fail closed" true at the *network stack* level
  rather than at the extension level.
- `network.proxy.socks_remote_dns = true` (locked) — DNS resolves at the proxy.
  An extension cannot set this pref; `proxyDNS: true` in `proxy.onRequest` only
  covers requests that reach the handler.
- `network.captive-portal-service.enabled` / `network.connectivity-service.enabled`
  `= false` (locked) — these are the two services that would otherwise phone home
  during startup, i.e. precisely in the uncovered window.
- Telemetry, Normandy, and update endpoints, all locked off.

These are asserted against the *running* browser by
`tests/acceptance/marionette_probe.py` with `expect-preview.json`. They are not
asserted from the contents of `openbook.cfg`, because a file on disk does not
prove the browser applied it.

### The ordering the extension *can* guarantee

Within the extension's own lifetime, ordering is correct and tested: both
routing callbacks are registered synchronously at module top level, **before**
the persisted state is read, and `DEFAULT_STATE` is fail-closed
(`killSwitch: true`, `connectionChoice: "unset"`). So a request racing the
extension's own startup — session restore is the realistic case — is blocked,
not allowed direct. `nodetests/startupgate.nodetest.ts` drives the actual
registered callbacks to prove it.

That guarantee starts when the module runs. It says nothing about the time
before that, and no amount of care inside the extension can extend it backwards.

## One decision, two callbacks (OB6-03)

Two different browser callbacks can be asked about the same request:

- `webRequest.onBeforeRequest` — page traffic; can cancel.
- `proxy.onRequest` — decides the route; also receives **browser-initiated
  traffic that never reaches `webRequest` at all** (PSM's OCSP and certificate
  fetches are the canonical case).

Because the second bypasses the first, answering `{type: "direct"}` there is a
real egress on the user's own IP even while the UI says "Blocked". Both
callbacks are therefore answered from a single `routingDecision()` value in
`background.ts`; `proxy.ts` no longer makes a decision of its own. When that
decision is "cancel", the route is a dead loopback SOCKS endpoint
(`127.0.0.1:9`, `proxyDNS: true`) — never `direct` — so the backstop does not
depend on the page having been cancelled.

A request is allowed only when **all four** agree: the live intention, the last
acknowledged *durable* state, the synchronous safety latch, and the verified
browser-level route (below). That is what keeps a gate-opening choice (a
first-run "browse normally") from routing direct during the window before its
write is durable.

## The route under the extension (ADR-0048)

Everything above runs inside the extension, and the extension is not there for
the first seconds of a launch, sees no request Firefox does not show it (the
DNS-over-HTTPS channel is the observed case), and may not load at all. So the
browser itself starts **every** launch blocked: `openbook.cfg` makes a SOCKS5
endpoint on `127.0.0.1:9` (nothing listens; names "resolved" there) the default
proxy and clears every stored proxy preference, including the extension's own
change from the previous session.

`src/baseroute.ts` is the only thing that changes it, through
`browser.proxy.settings`, and it believes only what it reads back:

| State | Browser-level route | Per-request answer (`proxy.onRequest`) |
|---|---|---|
| nothing chosen, damaged state, kill switch | the start-up block | the same dead end |
| proxy mode, healthy | the start-up block | the user's proxy |
| proxy mode, down / unverified | the start-up block | the dead end |
| normal browsing (stored, explicit) | `proxyType: "none"` | direct |

The block is lifted only after a normal-browsing choice is durable (first run)
or has been read from storage (later starts), and is put back **before** a
change that expects protection is written. A lift that cannot be made or read
back leaves everything denied and is reported on the welcome page and in the
popup. `proxy.onRequest` alone could not do this: Firefox returns the default
proxy when an extension answers `direct`, so a preference-level block cannot be
turned into a direct connection per request — and it must not be locked, or
normal browsing could never be chosen.

Consequences worth knowing: in proxy mode the browser's own DoH channel has
nowhere to go, which is the point (names are resolved by the proxy); a proxy
given by **hostname** cannot be resolved, so use an IP address; and a profile in
normal mode cannot load pages requested in the first moments of a start; the
extension loads them again once the route is open.

## Revocation is synchronous (OB6-04)

Three things are deliberately kept apart:

1. **Durable intent** — the user's choice, written through one serialized queue.
2. **Transient health** — two epoch stamps, in memory, outside that queue.
3. **A synchronous safety-deny latch** — also outside the queue.

A safety event (an observed WebRTC drift, a privacy-API failure, an
unverifiable or stale enforcement result, a failed probe, a configuration
change) closes every protected path in the *same synchronous turn*, before any
storage `await`. Revocation must never queue behind an unrelated preference
write. Re-opening requires a successful verification for the **current**
configuration epoch: an obsolete successful probe of a previous proxy, or a
late-landing enforcement result, certifies nothing.

Both stamps name a `configEpoch`, and that epoch is re-checked when a queued
write actually executes — not only when it was enqueued.

### Normal mode is not gated by the latch

An explicit normal/direct choice is not a protected path: there is no tunnel to
protect. A WebRTC drift therefore does **not** block ordinary browsing, because
doing so would break normal-mode video calls for no privacy gain. Normal mode is
still covered by the pref/policy layer. The latch gates protected paths only.

## What a real browser-level boundary would need

The current design cannot be made airtight from inside a WebExtension. A
browser-level boundary would need, at minimum:

1. **The gate in the network stack, not in an add-on.** A patch to Necko that
   refuses non-proxied sockets in protected mode, keyed off a locked pref, would
   cover the pre-extension window and would not depend on an add-on being
   enabled. `network.proxy.failover_direct=false` is the small, already-shipped
   version of this idea.
2. **A protected mode the user cannot silently leave.** Today `about:addons`
   can disable the extension, and nothing else changes: no warning, no visible
   state change, and routing quietly becomes normal.
3. **Integrity of the XPI.** The XPIs ship unsigned in the application scope
   (`--with-unsigned-addon-scopes=app`). Anything with write access to the
   install root can replace them. They are root-owned `0444` in the package,
   which is the mitigation, not a guarantee.
4. **A trustworthy indicator.** The popup reports extension state. If the
   extension is gone, so is the indicator — the failure is invisible in exactly
   the case that matters most.

Items 2 and 4 are the ones a user would notice; item 1 is the one that closes
the startup window.

## User-visible failure states

| State | What the user sees today | What they *should* see |
|---|---|---|
| Fresh profile, no choice made | Welcome page; traffic blocked | correct as-is |
| Proxy configured, path not yet proven | "Blocked" in the popup | correct as-is |
| Probe failing / degraded | "Blocked", with the reason | correct as-is |
| WebRTC enforcement unverified | "Blocked" (`block-webrtc-uncontrolled`) | correct as-is |
| No `checkUrl` configured | "Blocked", popup explains health is unprovable | correct as-is |
| Corrupt stored state | "config-error"; blocked, never reset to direct | correct as-is |
| **Extension disabled by the user** | **nothing — browsing silently becomes normal** | a browser-level warning |
| **XPI missing or corrupt** | **nothing — the browser starts and browses normally** | a startup failure, or a visible banner |
| Pre-extension startup window | nothing | covered by pref/policy layer only |

The last three rows are the honest gaps. The first two of them are why
`tests/acceptance/installed-extension-boundary.md` records those scenarios as
*observations* rather than passes: "the browser still launches" is not "the user
is still protected".

OpenBook ships no default probe endpoint. Without a user-supplied `checkUrl` the
proxy path can never be proven healthy, so protected mode stays blocked — that
is deliberate (invariant 1: no unsolicited outbound connections), not a bug.

## See also

- `tests/acceptance/installed-extension-boundary.md` — the runtime acceptance
  plan for the boundary described here (OB6-14).
- `tests/acceptance/marionette_probe.py` — how to ask the *running* browser what
  it actually enforces.
- `extensions/proxy-manager/README.md` — the extension's own scope and limits.
