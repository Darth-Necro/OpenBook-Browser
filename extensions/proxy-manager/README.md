<!-- SPDX-License-Identifier: MPL-2.0 -->
# OpenBook Proxy (`proxy-manager`)

Phase 3 per-profile proxy with **fail-closed** enforcement and the four
mandatory leak controls (build plan §6). A bundled, first-party WebExtension.

- Manifest: V2, id `proxy-manager@openbook.browser`, Firefox 145+.
- Permissions: `proxy`, `privacy`, `webRequest`, `webRequestBlocking`,
  `storage`, `<all_urls>`. (DNS is handled via `proxyDNS` in `proxy.onRequest`,
  not the `dns` API, so no `dns` permission is requested — least privilege.)
- No telemetry. No outbound connections except the health-check probe, which
  goes **through the configured proxy**.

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
| 2 | **DNS** | `proxy.onRequest` returns `proxyDNS:true` for SOCKS so DNS resolves at the proxy, not the local OS resolver. With a proxy expected the browser-level route stays on the loopback dead end (`src/baseroute.ts`), so Firefox's own DoH channel cannot connect direct either. | `network.proxy.socks_remote_dns`, `network.trr.mode` 3 — DoH only, no plaintext fallback (autoconfig/policy) |
| 3 | **IPv6** | Surfaced as a warning + setting. For a v4-only proxy, native IPv6 can bypass the tunnel; the extension warns. | `network.dns.disableIPv6` (autoconfig/policy) |
| 4 | **Fail-closed** | A **blocking** `webRequest.onBeforeRequest` listener that CANCELS every request whenever `decideRequest(state).cancel` is true (kill-switch engaged with no usable proxy, or proxy enabled but health-check failing/degraded/unknown). A periodic probe through the proxy flips health. **Never silently falls back to direct.** | (extension-enforced) |

Controls 2 and 3 are **pref/policy-backed** because an extension cannot set
those network prefs; the `proxy-manager` UI surfaces and explains them, and the
OpenBook autoconfig/policy layer (`config/`) sets the actual values.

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

## Block until chosen — the route under the extension (ADR-0048)

The decision above only exists once this extension is running. Before that, and
if it never runs, the browser's own default route is a dead loopback SOCKS
endpoint set by `config/autoconfig/openbook.cfg` on every start.
`src/baseroute.ts` lifts it (`browser.proxy.settings` → `proxyType: "none"`)
only for a stored, explicit normal-browsing choice, verifies every change by
reading it back, and re-asserts the block in every other state; routing is
denied while the verified route is not the one the state calls for.
`browser.proxy.settings.set()` needs the private-windows permission, granted by
`policies.json` (`private_browsing: true`). See `docs/PROTECTED-MODE.md`.

Give the proxy as an **IP address** (or `localhost`): with DoH-only DNS and no
direct DoH while a proxy is expected, a proxy hostname cannot be resolved.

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
  toggle the kill-switch, show status (protected / blocked / leaky / direct).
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

## Scope and limits

The fail-closed gate in this extension is **not** a browser-level boundary: it
is inactive before the background module runs, and it disappears entirely if the
extension is disabled or removed. Read `docs/PROTECTED-MODE.md` before making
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

- The installed-browser leak gate exists: `tests/acceptance/proxy_leak_gate.py`
  drives this extension's popup in a packaged candidate against a local SOCKS
  fixture, under an external packet capture, and is run by
  `build/scripts/candidate-acceptance.sh` as `proxy-live-leak-capture`
  (ADR-0046). It has **not passed**: on the 162.0 candidate it recorded FAIL, and
  its IPv6-on-the-wire check has never been executed (no host with IPv6).
- Wire the OS-WireGuard exit-IP verification path (Option 1) — a separate
  surface from this per-profile proxy.
- The health-check URL is **user-supplied per profile** — OpenBook ships no
  default probe endpoint (a hardcoded one would be unsolicited egress to a third
  party, invariant 1). Until the user sets one and a probe succeeds through the
  proxy, fail-closed keeps traffic blocked and the popup says why.
