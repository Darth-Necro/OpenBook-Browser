// SPDX-License-Identifier: MPL-2.0
// OpenBook Proxy — PURE fail-closed decision logic (no browser.* calls).
//
// Security invariant 2 (build plan §6 control 4): if the proxy/tunnel drops,
// BLOCK traffic; never silently fall back to direct. This module is the single
// source of truth for that decision and is fully unit-tested.

import {
  type ProxyManagerState,
  type ProxyConfig,
  type ProbeResult,
  type HealthState,
  type DisplayStatus,
  FAILURE_THRESHOLD
} from "./types.js";

export interface RequestDecision {
  /** True => cancel the network request (block). */
  cancel: boolean;
  /** Stable reason for diagnostics / popup messaging. */
  reason:
    | "allow-direct" // proxy off, kill-switch off: ordinary direct browsing
    | "allow-proxied" // proxy on + healthy: routed through proxy
    | "block-killswitch-no-proxy" // kill-switch on but no usable proxy
    | "block-health-failing" // proxy enabled but health check failing
    | "block-webrtc-uncontrolled"; // proxy healthy but WebRTC leak control unverified
}

/**
 * Decide whether to cancel a request given the current state. PURE.
 *
 * Rules:
 *   - If the kill-switch is OFF and the proxy is OFF → allow (plain direct).
 *   - If the proxy is ON and health is "healthy" → allow (it will be proxied).
 *   - Otherwise, whenever protection is expected (kill-switch on, or proxy on
 *     but unhealthy) → CANCEL. Never fall back to direct.
 *
 * The function deliberately treats "unknown" health as not-yet-safe: with the
 * kill-switch engaged, unknown blocks (fail-closed); only an explicit healthy
 * state permits proxied traffic.
 */
export function decideRequest(state: ProxyManagerState): RequestDecision {
  const hasProxy = state.proxyEnabled && state.proxy !== null;

  // Plain direct browsing: nothing engaged, nothing to protect.
  if (!state.killSwitch && !state.proxyEnabled) {
    return { cancel: false, reason: "allow-direct" };
  }

  // Proxy engaged and demonstrably healthy: allow only if WebRTC leak control
  // was also confirmed applied. If WebRTC control failed, traffic must still be
  // blocked — a peer connection could expose the real IP via ICE even while
  // HTTP traffic is proxied, so we cannot claim fail-closed with unverified
  // WebRTC enforcement. The user must investigate and re-enable/repair.
  if (hasProxy && state.health === "healthy") {
    if (state.webRtcControlFailed) {
      return { cancel: true, reason: "block-webrtc-uncontrolled" };
    }
    return { cancel: false, reason: "allow-proxied" };
  }

  // From here, protection is expected but not currently guaranteed.
  if (!hasProxy) {
    // Kill-switch on but no usable proxy configured/enabled → block.
    return { cancel: true, reason: "block-killswitch-no-proxy" };
  }

  // Proxy enabled but not healthy (failing/degraded/unknown) → block.
  return { cancel: true, reason: "block-health-failing" };
}

/**
 * Advance health given the previous state and a fresh probe result. PURE.
 *
 * Transitions:
 *   - "ok"      → healthy, failure counter reset to 0.
 *   - "fail"    → increment failures; degraded until the threshold, then failing.
 *   - "unknown" → preserve health but DO NOT clear failures (no positive signal).
 *
 * Returns the next health and the next consecutive-failure count.
 */
export function nextHealthState(
  prev: Pick<ProxyManagerState, "health" | "consecutiveFailures">,
  probe: ProbeResult
): { health: HealthState; consecutiveFailures: number } {
  if (probe === "ok") {
    return { health: "healthy", consecutiveFailures: 0 };
  }
  if (probe === "fail") {
    const failures = prev.consecutiveFailures + 1;
    const health: HealthState =
      failures >= FAILURE_THRESHOLD ? "failing" : "degraded";
    return { health, consecutiveFailures: failures };
  }
  // unknown: keep prior failure count; if we had never succeeded, stay unknown.
  const health: HealthState =
    prev.health === "healthy" ? "healthy" : prev.health === "unknown" ? "unknown" : prev.health;
  return { health, consecutiveFailures: prev.consecutiveFailures };
}

/**
 * Map state to the user-facing status shown in the popup. PURE.
 *   - protected:         SOCKS proxy on + healthy; DNS resolved at proxy (fully private).
 *   - proxied-dns-local: HTTP/HTTPS proxy on + healthy; TCP proxied but DNS
 *                        is resolved by the local OS resolver — NOT private. Firefox
 *                        does not support DNS-over-HTTP-CONNECT, so proxyDNS has no
 *                        effect for these types. The user must know the difference.
 *   - blocked:           fail-closed is actively cancelling traffic.
 *   - leaky:             proxy off but kill-switch on; direct would leak.
 *   - direct:            explicit direct with nothing engaged.
 */
export function displayStatus(state: ProxyManagerState): DisplayStatus {
  const decision = decideRequest(state);
  if (decision.cancel) return "blocked";
  const hasProxy = state.proxyEnabled && state.proxy !== null;
  if (hasProxy && state.health === "healthy") {
    // Note: webRtcControlFailed is handled in decideRequest() — if WebRTC
    // control failed, decideRequest() already returned cancel=true, so we
    // never reach this branch for that state. displayStatus() only reaches
    // here when decideRequest() returned cancel=false AND the proxy is healthy.
    // SOCKS and SOCKS4 support proxyDNS:true, routing DNS through the tunnel.
    // HTTP and HTTPS CONNECT proxies do NOT carry DNS — the OS resolver is always
    // used first, and proxyDNS:true is silently ignored for these types. Showing
    // "protected" for an HTTP proxy would mislead the user: their DNS queries go
    // to whatever the OS resolver is (ISP, local network) in plaintext.
    const dnsProxied =
      state.proxy!.type === "socks" || state.proxy!.type === "socks4";
    return dnsProxied ? "protected" : "proxied-dns-local";
  }
  // not cancelling and not proxied => plain direct browsing
  return state.killSwitch ? "leaky" : "direct";
}

/** Proxy transport values that are actually meaningful routing choices. */
const VALID_PROXY_TYPES: ReadonlySet<string> = new Set(["socks", "socks4", "http", "https"]);

/**
 * Re-validate a full proxy config before it is allowed to mutate the
 * fail-closed state. PURE. The background is the authority and must never trust
 * the popup's client-side validation: a message that reaches the relay
 * (defense-in-depth for a future content script / second extension) could carry
 * a malformed config — e.g. a "direct" type (which would bypass the proxy
 * entirely while health shows "protected"), a false proxyDNS for SOCKS (leaking
 * DNS to the OS resolver), an HTTP checkUrl (downgradable), or an out-of-range
 * port. A null proxy (proxy disabled) is acceptable. Returns null when the
 * config is acceptable, or a stable reason string when it is not.
 */
export function rejectProxyConfig(proxy: ProxyConfig | null): string | null {
  if (proxy === null) return null;
  if (typeof proxy.type !== "string" || !VALID_PROXY_TYPES.has(proxy.type)) {
    return "invalid-type";
  }
  if (!isValidEndpoint(proxy.host, proxy.port)) return "invalid-endpoint";
  if ((proxy.type === "socks" || proxy.type === "socks4") && proxy.proxyDNS !== true) {
    return "socks-requires-proxydns";
  }
  if (proxy.checkUrl !== undefined && !isValidCheckUrl(proxy.checkUrl)) {
    return "invalid-check-url";
  }
  return null;
}

/** Validate a host:port pair for a proxy config. PURE. */
export function isValidEndpoint(host: string, port: number): boolean {
  if (typeof host !== "string" || host.trim().length === 0) return false;
  if (!Number.isInteger(port) || port < 1 || port > 65535) return false;
  // Reject obvious whitespace / scheme prefixes; host should be a bare host.
  if (/\s/.test(host) || host.includes("://")) return false;
  return true;
}

/**
 * Validate a user-supplied health-check URL. PURE.
 * HTTPS only (the probe must not be downgradable), no embedded credentials,
 * and no fragment: the probe matches the in-flight request by exact-string
 * equality with the network-layer details.url, which never carries a fragment,
 * so a stored fragment would make the probe cancel itself (permanent block).
 */
export function isValidCheckUrl(url: string): boolean {
  if (typeof url !== "string" || url.trim().length === 0) return false;
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }
  if (parsed.protocol !== "https:") return false;
  if (parsed.username !== "" || parsed.password !== "") return false;
  if (parsed.hash !== "") return false;
  return true;
}

/**
 * True when a request is THE active health probe. PURE.
 *
 * The probe is the single deliberate exemption from the fail-closed cancel:
 * without it, the blocking listener cancels the probe itself and health can
 * never become "healthy" (a deadlock). The exemption is deterministic and
 * narrow:
 *   - the URL must match the in-flight probe URL exactly, which carries a
 *     fresh per-probe random nonce a page cannot guess, and
 *   - the request must come from extension context (tabId === -1), which a
 *     page cannot forge.
 * The probe is still routed THROUGH the proxy (see resolveProxyInfo); it is
 * exempt from cancellation, never from proxying — so it cannot leak direct.
 */
export function isProbeRequest(
  details: { url: string; tabId: number },
  activeProbeUrl: string | null
): boolean {
  return (
    activeProbeUrl !== null &&
    details.tabId === -1 &&
    details.url === activeProbeUrl
  );
}
