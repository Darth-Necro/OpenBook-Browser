// SPDX-License-Identifier: MPL-2.0
// OpenBook Proxy — browser.proxy.onRequest handler.
//
// Returns proxy info per request. For SOCKS we set proxyDNS:true so DNS is
// resolved AT the proxy (leak control 2), never by the local OS resolver.
//
// The mapping from state -> proxy info is extracted as a pure function
// (`resolveProxyInfo`) so it is unit-testable without the browser. When the
// fail-closed decision says "cancel", the webRequest blocking listener cancels
// the request first; this handler additionally routes to a dead-end proxy (not
// "direct") as a backstop, and returns "direct" only when the user is
// intentionally browsing direct (no kill-switch, no proxy).

import { type ProxyManagerState, type ProxyConfig } from "./types.js";
import { decideRequest } from "./failclosed.js";

/** Firefox proxy.onRequest return shape (subset we emit). */
export interface FirefoxProxyInfo {
  type: "direct" | "socks" | "socks4" | "http" | "https";
  host?: string;
  port?: number;
  /** SOCKS-only: resolve DNS through the proxy. */
  proxyDNS?: boolean;
  username?: string;
}

/**
 * A dead-end SOCKS proxy on the loopback discard port. Returned for any request
 * the fail-closed decision would cancel.
 *
 * Why not "direct": the blocking webRequest listener cancels most requests
 * first, but Firefox dispatches some browser-initiated traffic (PSM's OCSP /
 * certificate fetches are the canonical case) to proxy.onRequest WITHOUT it
 * passing through the extension's webRequest.onBeforeRequest. Returning "direct"
 * for those would let them egress on the user's real IP while the UI shows
 * "Blocked". Routing them to a SOCKS proxy that nothing listens on — with
 * proxyDNS:true so name resolution cannot leak to the OS resolver either —
 * guarantees no traffic and no DNS leaves the machine. Invariant 2: fail closed.
 */
export const BLACKHOLE_PROXY: FirefoxProxyInfo = {
  type: "socks",
  host: "127.0.0.1",
  port: 9, // discard port; nothing listens here, so the connection dies
  proxyDNS: true
};

/** Pure: the configured proxy as Firefox proxy info (no health gating). */
function configuredProxyInfo(p: ProxyConfig): FirefoxProxyInfo {
  const info: FirefoxProxyInfo = {
    type: p.type,
    host: p.host,
    port: p.port
  };
  if ((p.type === "socks" || p.type === "socks4") && p.proxyDNS) {
    info.proxyDNS = true;
  }
  if (p.username) info.username = p.username;
  return info;
}

/**
 * Pure: derive what proxy.onRequest should return for the current state.
 *
 * - If fail-closed would cancel, route to BLACKHOLE_PROXY (a dead loopback
 *   SOCKS endpoint), never "direct". The blocking webRequest listener cancels
 *   the request first for page traffic, but browser-initiated traffic that
 *   bypasses webRequest (e.g. OCSP) must still not be allowed direct.
 * - SOCKS proxies always carry proxyDNS:true (remote DNS).
 * - The active health probe (`isProbe`) is special: it exists to MEASURE the
 *   proxy path, so it is routed through the configured proxy even while
 *   health is unknown/degraded/failing. It is never allowed to go direct —
 *   with no configured proxy there is no probe at all.
 */
export function resolveProxyInfo(
  state: ProxyManagerState,
  opts: { isProbe?: boolean } = {}
): FirefoxProxyInfo {
  const p: ProxyConfig | null = state.proxy;

  if (opts.isProbe && state.proxyEnabled && p !== null) {
    return configuredProxyInfo(p);
  }

  const decision = decideRequest(state);
  if (decision.cancel) {
    // Fail closed: send it to a dead-end proxy, NEVER direct. The blocking
    // listener cancels page requests first; this backstops browser-initiated
    // traffic (OCSP/cert fetches) that reaches proxy.onRequest but not
    // webRequest, which would otherwise leak the real IP.
    return BLACKHOLE_PROXY;
  }
  if (!state.proxyEnabled || p === null) {
    return { type: "direct" };
  }
  return configuredProxyInfo(p);
}

/**
 * Install the proxy.onRequest listener. `getState` is injected so the handler
 * always reads the latest state without capturing a stale snapshot; `isProbe`
 * identifies the in-flight health probe (see failclosed.isProbeRequest).
 */
export function installProxyHandler(
  getState: () => ProxyManagerState,
  isProbe: (details: { url: string; tabId: number }) => boolean
): void {
  browser.proxy.onRequest.addListener(
    (details) =>
      resolveProxyInfo(getState(), {
        isProbe: isProbe({ url: details.url, tabId: details.tabId })
      }),
    { urls: ["<all_urls>"] }
  );
}
