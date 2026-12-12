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
be softened. Since ADR-0058 the window is covered by the pref layer instead: the
start-up block described at the end of this section.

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

- **The start-up block (ADR-0058, "block until chosen").** `openbook.cfg` makes a
  SOCKS5 endpoint on `127.0.0.1:9` (the discard port; nothing listens; names
  resolved "at the proxy") the default proxy, and clears every `network.proxy.*`
  user value on every start. The browser therefore starts every launch offline,
  before any extension exists. Only proxy-manager changes it
  (`src/baseroute.ts`, `browser.proxy.settings`), to "no proxy", and only when its
  routing decision authorizes the direct route: the saved state was read, is not
  corrupt, and holds an acknowledged, explicit normal-browsing choice with nothing
  expecting protection. In every other state, proxy mode included, the block
  stays; in proxy mode `proxy.onRequest` routes each request to the user's proxy
  on top of it, so traffic the extension is never asked about (the
  DNS-over-HTTPS channel) dies on loopback instead of connecting direct. The
  extension reads the setting back after every change and denies everything
  while the value read is not the one wanted.

  What this was built against, observed on a 162.0 candidate *without* it: a
  fresh profile launched with a URL made one direct connection and one
  OS-resolver query before the extension's listener existed, and the DoH
  bootstrap connected to `9.9.9.9:443` on every launch, also with the popup
  showing "Blocked" and the proxy down. **The block itself has not yet been
  observed on a built browser from this tree**; what a capture must show is
  listed in ADR-0058.

  Its limits: it is a default, not a lock (a locked proxy pref cannot be changed
  by `proxy.settings`, and `proxy.onRequest` cannot turn a pref-level proxy into
  "direct"), so `about:config`, or another extension granted the proxy
  permission and private-window access, can change it within a session; it is
  reset at the next start and re-checked by the extension every 15 seconds, not
  continuously. Loopback destinations are not sent to it. Proxy settings typed
  into Firefox's Network Settings do not survive a restart.

These (the start-up block excepted, which no probe expectation covers yet) are
asserted against the *running* browser by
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

A request is allowed only when **all three** agree: the live intention, the last
acknowledged *durable* state, and the synchronous safety latch. That is what
keeps a gate-opening choice (a first-run "browse normally") from routing direct
during the window before its write is durable.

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

## Extension-lifetime boundary: where the claim is void

The routing gate is a statement about the browser **while the extension is loaded and enabled**.
OpenBook makes no claim for any of these:

1. **Before the extension loads** (the startup window described above). Only the pref/policy layer
   applies; since ADR-0058 that layer starts the browser offline (the start-up block).
2. **After the extension is disabled or removed** (`about:addons`, a corrupt or missing XPI, a policy
   change). The kill switch, health probe and WebRTC control are gone. For the rest of that session
   the browser-level route stays whatever it last was (direct, if normal browsing had been chosen;
   in proxy mode the start-up block, so nothing loads). From the next start the start-up block is
   back and nothing lifts it: the browser is offline. Nothing tells the user why.
3. **Non-browser and system traffic**: other applications, the OS updater, system DNS clients, and
   anything outside this browser process. OpenBook is not a VPN and has no system tunnel.
4. **Private windows, until proven.** See the next section.

## Private windows

What the sources actually say, and what each does and does not prove:

- `extensions/proxy-manager/manifest.json` declares `"incognito": "spanning"`.
- `config/policies/policies.json` sets `private_browsing: true` for `proxy-manager@openbook.browser`
  and does **not** set it for `ai-sidebar@openbook.browser`.
- Whether Firefox honors that policy entry for an application-scope, unsigned add-on is **not
  verified** in any built browser.

Correct reading rules, to prevent both false alarms and false comfort:

- An **omitted** `incognito` key does not by itself prove the extension is absent from private
  windows; the effective permission is the user/policy "run in private windows" grant.
- Adding `"incognito": "spanning"` does **not** by itself prove protection: the extension still needs
  private-window access to be granted.
- Acceptance therefore needs all three: `browser.extension.isAllowedIncognitoAccess()` evaluated from
  the extension itself in the installed browser, the observed blocked/allowed behavior of a
  private-window navigation, and a captured traffic record. The procedure is
  `tests/acceptance/installed-extension-boundary.md`, step 6. It has not been run on a current-pin
  build, so private-window protection is an **open claim** (`docs/remediation/open-claims.md`).

## What a real browser-level boundary would need

The current design cannot be made airtight from inside a WebExtension. A
browser-level boundary would need, at minimum:

1. **The gate in the network stack, not in an add-on.** A patch to Necko that
   refuses non-proxied sockets in protected mode, keyed off a locked pref, would
   cover the pre-extension window and would not depend on an add-on being
   enabled. `network.proxy.failover_direct=false` is the small, already-shipped
   version of this idea.
2. **A protected mode the user cannot silently leave.** Today `about:addons`
   can disable the extension with no warning. Since ADR-0058 routing does not
   quietly become normal (the start-up block returns at the next start and
   nothing lifts it), but the block is an unlocked default, and no indicator
   explains an offline browser.
3. **Integrity of the XPI.** The XPIs ship unsigned in the application scope
   (`--with-unsigned-addon-scopes=app`). Anything with write access to the
   install root can replace them. They are root-owned `0444` in the package,
   which is the mitigation, not a guarantee.
4. **A trustworthy indicator.** The popup reports extension state. If the
   extension is gone, so is the indicator — the failure is invisible in exactly
   the case that matters most.

Items 2 and 4 are the ones a user would notice; item 1 is the one that would
close the startup window against code already running in the profile. The
start-up block (ADR-0058) closes it only as a default.

## User-visible failure states

| State | What the user sees today | What they *should* see |
|---|---|---|
| Fresh profile, no choice made | Welcome page; traffic blocked | correct as-is |
| Proxy configured, path not yet proven | "Blocked" in the popup | correct as-is |
| Probe failing / degraded | "Blocked", with the reason | correct as-is |
| WebRTC enforcement unverified | "Blocked" (`block-webrtc-uncontrolled`) | correct as-is |
| No `checkUrl` configured | "Blocked", popup explains health is unprovable | correct as-is |
| Corrupt stored state | "config-error"; blocked, never reset to direct | correct as-is |
| Normal browsing chosen, start-up block not lifted or not confirmed | "Blocked", with that reason; the welcome page stays open with the error | correct as-is |
| Pages opened at start-up (normal profile) | a proxy error, then the page loads again once the block is lifted | no error flash |
| **Extension disabled by the user** | **nothing in that session; from the next start the browser is offline (proxy error pages), with no explanation** | a browser-level warning |
| **XPI missing or corrupt** | **the browser starts offline (proxy error pages), with no explanation** | a startup failure, or a visible banner |
| Pre-extension startup window | proxy error pages until the extension has read its state | covered by the start-up block (ADR-0058) |

The extension-disabled, XPI-missing and startup-window rows are the honest gaps. The first two of them are why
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
