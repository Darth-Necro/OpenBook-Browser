<!-- SPDX-License-Identifier: MPL-2.0 -->
# OpenBook Proxy (`proxy-manager`)

Phase 3 per-profile proxy with **fail-closed** enforcement and the four
mandatory leak controls (build plan §6). A bundled, first-party WebExtension.

- Manifest: V2, id `proxy-manager@openbook.browser`, Firefox 145+.
- Permissions: `proxy`, `privacy`, `webRequest`, `webRequestBlocking`,
  `storage`, `<all_urls>`. (DNS is handled via `proxyDNS` in `proxy.onRequest`,
  not the `dns` API, so no `dns` permission is requested — least privilege.)
- No telemetry of its own. It makes no connection of its own except the health-check probe to
  the URL the user supplied, which goes **through the configured proxy**. This says nothing about
  the browser's other traffic (approved security services are listed in
  `release/egress-policy.json`).
- Locale: the popup is localized (en, es); `options.html` and `home.html` are English-only
  (deferred by ADR-0033).

## Non-goal (explicit)

A browser is **not** a system VPN — that is kernel/OS networking. Per §6 the
supported real tunnel is **Option 1: OS-level WireGuard/OpenVPN**; this
extension implements **Option 2: per-profile SOCKS5/HTTP proxy + leak
prevention**, which is only safe with strict fail-closed + all four leak
controls. It points at *your own* endpoint; it ships no proxy/VPN service.

## The four leak controls — enforced WHERE

| # | Control | Enforced by | Backing pref/policy |
|---|---|---|---|
| 1 | **WebRTC** | This extension via `browser.privacy.network` — disables `peerConnectionEnabled` and sets `webRTCIPHandlingPolicy = disable_non_proxied_udp` whenever a proxy is active or the kill-switch is on, so ICE cannot expose the real IP. | (extension-enforced) |
| 2 | **DNS** | `proxy.onRequest` returns `proxyDNS:true` for SOCKS so DNS resolves at the proxy, not the local OS resolver. | `network.proxy.socks_remote_dns` (locked in `openbook.cfg`) |
| 3 | **IPv6** | Surfaced as a warning + setting. For a v4-only proxy, native IPv6 can bypass the tunnel; the extension warns. | `network.dns.disableIPv6` (a user-changeable `defaultPref` in `openbook.cfg`, NOT locked and not enforced by policy) |
| 4 | **Fail-closed** | A **blocking** `webRequest.onBeforeRequest` listener that CANCELS every request whenever `decideRequest(state).cancel` is true (kill-switch engaged with no usable proxy, or proxy enabled but health-check failing/degraded/unknown). A periodic probe through the proxy flips health. **Never silently falls back to direct.** | (extension-enforced) |

Controls 2 and 3 depend on browser prefs because an extension cannot set
those network prefs; the `proxy-manager` UI surfaces and explains them, and the
OpenBook autoconfig layer (`config/`) sets the values: `socks_remote_dns` is locked,
IPv6 disabling is only a default the user can change. None of this has been
observed as packets in an installed browser (`proxy-live-leak-capture` is NOT_RUN).

## Fail-closed model (security invariant 2)

`decideRequest(state)` is a **pure** function (`src/failclosed.ts`) — the single
source of truth, fully unit-tested:

- kill-switch OFF and proxy OFF → allow (plain direct browsing).
- proxy ON **and** `health === "healthy"` → allow (routed through proxy).
- otherwise (kill-switch on with no usable proxy, or proxy on but
  unhealthy/unknown) → **cancel**. Uncertainty blocks.

`nextHealthState(prev, probe)` advances health: `ok → healthy` (reset failures),
`fail → degraded` then `failing` at the `FAILURE_THRESHOLD`, `unknown` preserves
prior state without granting a positive signal. Reconfiguring the proxy resets
health to `unknown`, so traffic is blocked until the path is re-proven.

The default state is fail-closed: `killSwitch:true`, proxy unconfigured ⇒
traffic blocked until the user configures and the probe succeeds.

## Health-check loop

`background.ts` fetches a check endpoint every 15s **through the proxy** (HEAD,
5s timeout). Success → `healthy`; failure/timeout → increments failures →
`degraded`/`failing` → fail-closed blocks. The probe only runs when a proxy is
enabled and configured.

## Files

- `src/types.ts` — state + config types, defaults, `FAILURE_THRESHOLD`.
- `src/failclosed.ts` — **pure**: `decideRequest`, `nextHealthState`,
  `displayStatus`, `isValidEndpoint`.
- `src/proxy.ts` — `proxy.onRequest` handler + pure `resolveProxyInfo`
  (SOCKS `proxyDNS:true`).
- `src/leakcontrols.ts` — pure `webrtcPolicyFor` / `ipv6WarningFor` +
  side-effecting `applyWebRtcPolicy`.
- `src/background.ts` — wires the proxy handler, the blocking fail-closed
  listener, the health-check loop, WebRTC application, and persistence.
- `popup.html` / `src/popup.ts` / `popup.css` — configure host/port/type,
  toggle the kill-switch, show status (protected / blocked / pending / unavailable / corrupt / paused / not verified / direct; see docs/adr-pending/A2.md).
- `src/__tests__/` — jest unit tests.

## Build / test

```sh
npm ci          # locked install
npm run build   # tsc -p tsconfig.json (strict, zero errors)
npm test        # jest
```

There is no `lint` script. It used to shell out to `web-ext lint`, which no gate
ever ran; the dependency pulled in 283 transitive packages for a command nobody
invoked, so both were removed. The corroborating, dependency-free runner is:

```sh
../../tools/tsrun/run.sh nodetests/*.nodetest.ts   # node:test, no npm install
```

## Accessibility

Regression-tested against the page controllers (`nodetests/a11y-keyboard.nodetest.ts`,
`nodetests/popup.nodetest.ts`) after a keyboard-only run of a built candidate (ADR-0072):

- keyboard focus draws a solid ring in the text colour, set off from the control
  (`popup.css`, `:focus-visible`), on the welcome page, the settings page and the popup;
- the settings page says when a save was applied (a polite status region after the Save
  button) and then follows the background's health check, so "failing" or "protected"
  appears without a reload; that follow-up never rewrites the form;
- the popup's status is a polite status region and refusals go to an alert region;
- "Use normal browsing" hands keyboard focus to "Re-check now" before it hides itself.

Not done: fields are not marked `aria-invalid` when validation fails, and no screen reader
has been used on any of these pages.

## Scope and limits

**Extension-lifetime boundary.** No claim is made in private windows until proven (below), or for
non-browser / system traffic. Before this extension has loaded, and after it is disabled or removed,
the only cover is the start-up block below.

**Start-up block ("block until chosen", ADR-0058).** `openbook.cfg` starts every launch with all
traffic pointed at a dead loopback SOCKS5 proxy (`127.0.0.1:9`, names resolved at the proxy).
`src/baseroute.ts` changes it through `browser.proxy.settings`, to "no proxy", only while the
routing decision in `background.ts` authorizes the direct route (saved state read, not corrupt, an
acknowledged explicit normal-browsing choice, nothing expecting protection), reads every change
back, and `routingDecision()` denies everything while the value read is not the one wanted. In
proxy mode the block stays and `proxy.onRequest` routes to the configured proxy on top of it, so
the DNS-over-HTTPS channel has no direct route. Consequences: the browser is offline until a mode
is chosen (the welcome page is shown on every start with no choice made); pages opened at
start-up show a proxy error and are loaded again after the lift; Firefox's own proxy settings are
reset each start; with this extension disabled or removed the browser stays offline; a proxy given
by host name cannot be looked up and stays blocked (use an IP address); loopback is not blocked.
It is a default, not a lock: `about:config` or another extension with the proxy permission can
change it within a session (re-checked every 15 seconds, reset at the next start). Component-tested
(`nodetests/baseroute*.nodetest.ts`); not yet observed in an installed browser.

**Private windows.** The manifest declares `"incognito": "spanning"` and the enterprise policy sets
`private_browsing: true` for this add-on. Neither proves protection by itself, and an omitted key
alone would not prove failure either. Acceptance needs
`browser.extension.isAllowedIncognitoAccess()` from the installed extension, observed private-window
behavior, and captured traffic (`tests/acceptance/installed-extension-boundary.md`, step 6). That has
not been run on a current-pin build.

**DNS / DoH.** DoH (Quad9, user-editable) is the default, with no plaintext system-resolver fallback
(`trr.mode` 3, `DNSOverHTTPS.Fallback: false`; owner confirmation pending). See `release/egress-policy.json`.

The fail-closed gate in this extension is **not** a browser-level boundary: it
is inactive before the background module runs, and it disappears entirely if the
extension is disabled or removed (the pref-level start-up block is what remains). Read `docs/PROTECTED-MODE.md` before making
any claim about what "protected" means, and
`tests/acceptance/installed-extension-boundary.md` for the runtime acceptance
plan that has to pass before OB6-14 can be called accepted.

Two properties this extension guarantees internally, both regression-tested
against the ACTUAL registered callbacks:

- **One routing decision** (OB6-03) — `webRequest.onBeforeRequest` and
  `proxy.onRequest` are answered from the same `routingDecision()` value, so
  they cannot disagree about a request. A blocked request routes to a dead
  loopback SOCKS endpoint, never `direct`, because browser-initiated traffic
  (OCSP/cert fetches) reaches `proxy.onRequest` without passing through
  `webRequest`. See `nodetests/routingdecision.nodetest.ts`.
- **Synchronous revocation** (OB6-04) — a safety event closes every protected
  path in the same synchronous turn, outside the durable-write queue, so an
  unrelated pending write cannot delay it. Re-opening needs a successful
  verification of the CURRENT configuration epoch. See
  `nodetests/revocation.nodetest.ts`.

## TODO (needs a real Firefox build)

- `tests/leak/` harness: run the browser against a controlled proxy and assert
  no traffic escapes on WebRTC/DNS/IPv6, **including on tunnel failure** (the
  fail-closed assertion). That requires Marionette and a built browser, and is
  out of scope for jest.
- Wire the OS-WireGuard exit-IP verification path (Option 1) — a separate
  surface from this per-profile proxy.
- The health-check URL is **user-supplied per profile** — OpenBook ships no
  default probe endpoint (a hardcoded one would be unsolicited egress to a third
  party, invariant 1). Until the user sets one and a probe succeeds through the
  proxy, fail-closed keeps traffic blocked and the popup says why.
