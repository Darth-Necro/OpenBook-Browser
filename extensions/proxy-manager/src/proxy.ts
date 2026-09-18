// SPDX-License-Identifier: MPL-2.0
// OpenBook Proxy — browser.proxy.onRequest handler.
//
// Returns proxy info per request. For SOCKS we set proxyDNS:true so DNS is
// resolved AT the proxy (leak control 2), never by the local OS resolver.
//
// OB6-03: this module no longer makes its OWN routing decision. It is handed
// the single authoritative effective decision that background.ts also gives to
// webRequest.onBeforeRequest, so the two registered callbacks cannot disagree
// about the same request. Previously this handler called decideRequest() on the
// LIVE state while the blocking listener applied a stricter live-AND-committed
// rule; during the window where a gate-opening choice was written but not yet
// durable, the blocking listener cancelled page loads while this handler
// answered { type: "direct" } — a real egress for traffic that never reaches
// webRequest at all.
//
// The dead-end backstop is unchanged and stays INDEPENDENT of page
// cancellation: whenever the decision is "cancel", this handler answers a dead
// loopback SOCKS endpoint rather than "direct", because Firefox dispatches some
// browser-initiated traffic (PSM's OCSP / certificate fetches are the canonical
// case) to proxy.onRequest without it passing through the extension's
// webRequest listener.

import { type ProxyConfig } from "./types.js";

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
 * The ONE authoritative effective routing decision for a request (OB6-03).
 *
 * background.ts computes this once per request and hands the SAME value to both
 * registered callbacks: webRequest.onBeforeRequest cancels iff `cancel`, and
 * this handler routes on that same `cancel`. There is no second opinion.
 */
export interface RoutingView {
  /**
   * True => this request must not reach the network under the user's own IP.
   * Covers the durable intent, the last acknowledged durable state, and the
   * synchronous safety latch (see background.ts routingDecision()).
   */
  cancel: boolean;
  /** The endpoint to route through when the decision allows traffic. */
  proxy: ProxyConfig | null;
  /** Master on/off for routing through `proxy`. */
  proxyEnabled: boolean;
}

/**
 * A dead-end SOCKS proxy on the loopback discard port. Returned for any request
 * the effective decision would cancel.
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
 * Pure: turn the shared effective decision into what proxy.onRequest returns.
 *
 * - `view.cancel` => BLACKHOLE_PROXY (a dead loopback SOCKS endpoint), never
 *   "direct". This is the backstop for browser-initiated traffic that bypasses
 *   webRequest entirely, so it does not depend on the page being cancelled.
 * - SOCKS proxies always carry proxyDNS:true (remote DNS).
 * - The active health probe (`isProbe`) is special: it exists to MEASURE the
 *   proxy path, so it is routed through the configured proxy even while health
 *   is unknown/degraded/failing. It is never allowed to go direct — with no
 *   configured proxy there is no probe at all.
 */
export function resolveProxyInfo(
  view: RoutingView,
  opts: { isProbe?: boolean } = {}
): FirefoxProxyInfo {
  const p: ProxyConfig | null = view.proxy;

  if (opts.isProbe && view.proxyEnabled && p !== null) {
    return configuredProxyInfo(p);
  }
  if (view.cancel) {
    return BLACKHOLE_PROXY;
  }
  if (!view.proxyEnabled || p === null) {
    return { type: "direct" };
  }
  return configuredProxyInfo(p);
}

/**
 * Install the proxy.onRequest listener. `getRouting` is injected so the handler
 * always reads the CURRENT shared decision — the very value background.ts also
 * applies in webRequest.onBeforeRequest — without capturing a stale snapshot;
 * `isProbe` identifies the in-flight health probe (see failclosed.isProbeRequest).
 */
export function installProxyHandler(
  getRouting: () => RoutingView,
  isProbe: (details: { url: string; tabId: number }) => boolean
): void {
  browser.proxy.onRequest.addListener(
    (details) =>
      resolveProxyInfo(getRouting(), {
        isProbe: isProbe({ url: details.url, tabId: details.tabId })
      }),
    { urls: ["<all_urls>"] }
  );
}
