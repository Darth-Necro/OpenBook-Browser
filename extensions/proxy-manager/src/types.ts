// SPDX-License-Identifier: MPL-2.0
// OpenBook Proxy — shared types for the proxy + leak-control state machine.

/** Proxy transport. SOCKS5 is preferred because it can carry remote DNS. */
export type ProxyType = "socks" | "socks4" | "http" | "https";

/** User-configured proxy endpoint. */
export interface ProxyConfig {
  type: ProxyType;
  host: string;
  port: number;
  /** Resolve DNS at the proxy (SOCKS only). Backs proxyDNS in onRequest. */
  proxyDNS: boolean;
  /** Optional username for proxy auth (passed to Firefox proxy auth, not here). */
  username?: string;
  /**
   * User-chosen HTTPS URL fetched THROUGH the proxy to prove the path is
   * alive. OpenBook ships no default endpoint (shipping one would hardcode
   * unsolicited egress to a third party — invariant 1); without it the proxy
   * cannot be proven healthy and fail-closed keeps blocking.
   */
  checkUrl?: string;
}

/** Health-check probe outcome. */
export type ProbeResult = "ok" | "fail" | "unknown";

/** Derived health of the proxy path. */
export type HealthState = "healthy" | "degraded" | "failing" | "unknown";

/**
 * The full runtime state the fail-closed decision depends on. Kept plain and
 * serializable so it round-trips through storage and is trivially testable.
 */
export interface ProxyManagerState {
  /**
   * Persisted-state schema version. Bumped when the shape changes so
   * parseStoredState() can migrate old profiles deterministically instead of
   * silently accepting a stale shape. See statestore.ts.
   */
  schemaVersion: number;
  /**
   * Explicit, first-run connection choice. Distinguishes a truly fresh profile
   * (never chose) from one that deliberately selected normal/direct browsing.
   * A fresh profile MUST NOT be treated as "chose direct" — it stays fail-closed
   * until the user makes the choice (proposal §4/§8). Migrated proxy users keep
   * their choice.
   */
  connectionChoice: ConnectionChoice;
  /** Master on/off for routing through the configured proxy. */
  proxyEnabled: boolean;
  /** The configured endpoint, or null if unconfigured. */
  proxy: ProxyConfig | null;
  /**
   * Fail-closed kill-switch. When true, traffic is blocked unless the proxy is
   * enabled AND healthy. This is the user-facing "never leak" guarantee.
   */
  killSwitch: boolean;
  /** Latest derived health of the proxy path. */
  health: HealthState;
  /** Consecutive probe failures (drives degraded -> failing). */
  consecutiveFailures: number;
  /**
   * True when WebRTC leak control is NOT currently verified safe — the last
   * applyWebRtcPolicy() returned false, an enforcement is pending/in-transition,
   * or a competing controller drifted the effective value. decideRequest()
   * blocks the proxied-healthy path while this is set (we cannot claim
   * fail-closed with unverified WebRTC enforcement). Cleared only by a verified
   * enforcement for the CURRENT configuration epoch (see enforcement.ts).
   */
  webRtcControlFailed: boolean;
}

/**
 * The user's explicit first-run connection choice.
 *   "unset"  — fresh profile; no choice made yet (stays fail-closed).
 *   "normal" — user explicitly chose normal/direct browsing (not a VPN).
 *   "proxy"  — user configured a proxy; protection is expected.
 */
export type ConnectionChoice = "unset" | "normal" | "proxy";

/**
 * The explicit, versioned connection mode shown to the user and used to reason
 * about routing (proposal §8). Derived from state; never inferred ad-hoc.
 */
export type ConnectionMode =
  | "unconfigured" // fresh; onboarding shown, browsing gated on the explicit choice
  | "normal" // normal/direct browsing with hardening (no VPN/anonymity claim)
  | "proxy-connecting" // proxy selected, health not yet proven — traffic blocked
  | "proxy-active" // proxy selected, healthy, leak controls verified
  | "proxy-blocked" // proxy selected but failing/unverified — traffic blocked
  | "proxy-paused" // proxy configured but switched off — traffic blocked until normal is chosen or it is re-enabled
  | "blocked" // explicit normal choice with the kill switch on — traffic blocked by the user's choice
  | "config-error"; // saved state is invalid/corrupt — fail closed, needs user action

/**
 * Public status shown in the popup.
 *   protected       — SOCKS proxy on + healthy; DNS routed through proxy (fully private).
 *   proxied-dns-local — HTTP/HTTPS proxy on + healthy; traffic proxied but DNS
 *                      resolved by local OS resolver (not private — DNS leaks).
 *   blocked         — fail-closed is cancelling all traffic.
 *   leaky           — proxy off but kill-switch on; direct would leak.
 *   direct          — no proxy, no kill-switch; plain browsing.
 *
 * The background reports these additional, distinct states (A2); none of them
 * is ever shown as direct or protected:
 *   pending     — the saved state has not loaded yet, or a change is awaiting
 *                 its durable write and traffic is blocked meanwhile.
 *   unavailable — the saved state could not be read at all (storage failure).
 *   corrupt     — the saved state was invalid and is being treated as unsafe.
 *   paused      — a proxy is configured but switched off; traffic blocked.
 *   unverified  — the proxy path was proven but the effective leak control
 *                 (WebRTC) is not verified: protected-unverified, traffic blocked.
 */
export type DisplayStatus =
  | "protected"
  | "proxied-dns-local"
  | "blocked"
  | "leaky"
  | "direct"
  | "pending"
  | "unavailable"
  | "corrupt"
  | "paused"
  | "unverified";

/** IPv6 handling preference (leak control 3). */
export interface IPv6Preference {
  /** Whether the active tunnel/proxy is known to carry IPv6. */
  tunnelCoversIPv6: boolean;
}

/** Current persisted-state schema version. */
export const STATE_SCHEMA_VERSION = 2;

export const DEFAULT_STATE: ProxyManagerState = {
  schemaVersion: STATE_SCHEMA_VERSION,
  connectionChoice: "unset",
  proxyEnabled: false,
  proxy: null,
  killSwitch: true, // fail-closed by default: safer to block than to leak
  health: "unknown",
  consecutiveFailures: 0,
  webRtcControlFailed: false
};

/** Failures tolerated before health flips from degraded to failing. */
export const FAILURE_THRESHOLD = 2;
