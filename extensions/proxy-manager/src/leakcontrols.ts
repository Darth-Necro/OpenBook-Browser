// SPDX-License-Identifier: MPL-2.0
// OpenBook Proxy — leak controls 1 (WebRTC), 2 (DNS), 3 (IPv6).
//
// Control 4 (fail-closed) lives in failclosed.ts + background.ts.
//
// What is enforced WHERE:
//   1. WebRTC  — enforced by THIS extension via browser.privacy.network
//                (peerConnectionEnabled / webRTCIPHandlingPolicy).
//   2. DNS     — proxyDNS:true in proxy.onRequest (proxy.ts) for SOCKS, backed
//                by the `network.proxy.socks_remote_dns` pref set via
//                autoconfig/policy (NOT settable from an extension).
//   3. IPv6    — surfaced here as a warning + setting; the actual
//                `network.dns.disableIPv6` pref is set via autoconfig/policy.
//
// The pure helpers (`webrtcPolicyFor`, `ipv6WarningFor`) are unit-testable.

import { type ProxyManagerState } from "./types.js";
import { decideRequest } from "./failclosed.js";

/** WebRTC enforcement we apply via browser.privacy.network. */
export interface WebRtcPolicy {
  /** false disables peer connections entirely (strongest, prevents ICE leak). */
  peerConnectionEnabled: boolean;
  /**
   * When peer connections remain enabled, force ICE to use only the proxy and
   * never expose host/local candidates. "disable_non_proxied_udp" is the
   * leak-safe mode when a proxy is active.
   */
  webRTCIPHandlingPolicy:
    | "default"
    | "default_public_interface_only"
    | "default_public_and_private_interfaces"
    | "disable_non_proxied_udp";
}

/**
 * Pure: decide the WebRTC policy for the current state.
 *
 * When a proxy is active we MUST NOT let ICE expose the real IP. The leak-safe
 * choice is to disable non-proxied UDP; the strongest is to disable peer
 * connections outright. We default to disabling peer connections whenever the
 * proxy is engaged (and keep the handling policy locked to the safe mode in
 * case another component re-enables peer connections).
 */
export function webrtcPolicyFor(state: ProxyManagerState): WebRtcPolicy {
  const proxyActive = state.proxyEnabled && state.proxy !== null;
  // Derive from the same fail-closed decision that gates ordinary requests.
  // WebRTC/ICE bypasses webRequest and proxy.onRequest, so it must be disabled
  // in EVERY state where traffic is blocked or proxied — not merely when a
  // proxy object is present. Keying the old check on `proxy !== null` left a
  // gap: the state {proxyEnabled:true, proxy:null, killSwitch:false} blocks all
  // ordinary traffic (decideRequest → cancel) yet left peer connections enabled,
  // so WebRTC could still leak the real IP while the UI showed "blocked".
  const blocked = decideRequest(state).cancel;
  if (proxyActive || blocked || state.killSwitch) {
    return {
      peerConnectionEnabled: false,
      webRTCIPHandlingPolicy: "disable_non_proxied_udp"
    };
  }
  // No proxy and no kill-switch: leave WebRTC at the browser default. (Hardened
  // global defaults are still applied by autoconfig; this is the extension's
  // proxy-scoped behavior only.)
  return {
    peerConnectionEnabled: true,
    webRTCIPHandlingPolicy: "default"
  };
}

/**
 * Pure: the STRICTER of two WebRTC policies. Peer connections stay enabled only
 * when BOTH policies allow them. Used to enforce the stricter of the live
 * (possibly speculative, unacknowledged) state and the last acknowledged state,
 * so a pending gate-opening change can never relax WebRTC ahead of its durable
 * acknowledgement (and a rollback can never leave it relaxed).
 */
export function stricterWebRtcPolicy(a: WebRtcPolicy, b: WebRtcPolicy): WebRtcPolicy {
  if (!a.peerConnectionEnabled) return a;
  if (!b.peerConnectionEnabled) return b;
  return a;
}

export interface IPv6Warning {
  /** True => warn the user that IPv6 may bypass a v4-only tunnel. */
  warn: boolean;
  message: string;
}

/**
 * Pure: produce an IPv6 leak warning. If a proxy/tunnel is active but is not
 * known to carry IPv6, native IPv6 connectivity can bypass it and leak the real
 * address. The extension surfaces the warning; the actual disable is the
 * `network.dns.disableIPv6` pref (autoconfig/policy backed).
 */
export function ipv6WarningFor(
  state: ProxyManagerState,
  tunnelCoversIPv6: boolean
): IPv6Warning {
  const proxyActive = state.proxyEnabled && state.proxy !== null;
  if (proxyActive && !tunnelCoversIPv6) {
    return {
      warn: true,
      message:
        "This proxy may be IPv4-only. Native IPv6 can bypass it and expose your real address. Keep IPv6 disabled (network.dns.disableIPv6 is an OpenBook default that you can change) for a v4-only proxy."
    };
  }
  return { warn: false, message: "" };
}

/** The pref name that backs DNS-through-proxy (documentation surface). */
export const SOCKS_REMOTE_DNS_PREF = "network.proxy.socks_remote_dns";
/** The pref name that backs IPv6 disabling (documentation surface). */
export const DISABLE_IPV6_PREF = "network.dns.disableIPv6";

/**
 * Apply the WebRTC policy via browser.privacy.network. Returns true when all
 * settings were applied or confirmed locked by policy; returns false when a
 * setting was rejected for an unknown reason (API unavailable, conflicting
 * extension, or an unsafe effective value). Side-effecting; the decision itself
 * is `webrtcPolicyFor`. Callers that gate the "protected" label should treat a
 * false return as unverified leak-control coverage.
 */
/**
 * Per-apply diagnostic record (A-G2b): exactly what each privacy call did, so a
 * stuck "control failed" flag can be attributed to a cause instead of guessed
 * at. Contains no user data: only policy values, level-of-control strings and
 * error NAMES.
 */
export interface WebRtcApplyDiag {
  wanted: WebRtcPolicy;
  /** "resolved" | "threw:<ErrorName>" for each set() call. */
  peerSet: string;
  /** Effective readback taken right after set(); null if get() threw. */
  peerRead: { value: boolean; levelOfControl: string } | null;
  peerReadError: string | null;
  handlingSet: string;
  handlingRead: { value: string; levelOfControl: string } | null;
  handlingReadError: string | null;
  /** Result returned to the controller. */
  ok: boolean;
  /** Which check failed ("" when ok). */
  failReason: string;
}

function errName(e: unknown): string {
  return e instanceof Error ? e.name : typeof e;
}

export async function applyWebRtcPolicy(
  policy: WebRtcPolicy,
  diag?: (d: WebRtcApplyDiag) => void
): Promise<boolean> {
  let ok = true;
  const d: WebRtcApplyDiag = {
    wanted: policy,
    peerSet: "not-called",
    peerRead: null,
    peerReadError: null,
    handlingSet: "not-called",
    handlingRead: null,
    handlingReadError: null,
    ok: true,
    failReason: ""
  };

  // Shared readback: verify the effective value matches what we need.
  // Called both on exception AND on false-return: Mozilla documents that
  // BrowserSetting.set() may resolve false when the extension did not change
  // the setting (e.g. the value was already correct, or a policy/extension
  // holds precedence). Without this readback, a false return with an unsafe
  // effective value would still show "Protected".
  const verifyPeerConnectionReadback = async (): Promise<void> => {
    try {
      const detail = await browser.privacy.network.peerConnectionEnabled.get({});
      d.peerRead = { value: detail.value, levelOfControl: String(detail.levelOfControl) };
      if (
        detail.levelOfControl === "not_controllable" ||
        detail.levelOfControl === "controlled_by_other_extensions"
      ) {
        // Another extension or policy controls this — only safe if the effective
        // value matches what we need.
        if (detail.value !== policy.peerConnectionEnabled) {
          ok = false;
          d.failReason = "peer-value-differs-uncontrolled";
        }
      } else if (detail.value !== policy.peerConnectionEnabled) {
        // Applied but the effective value still disagrees — unknown reason.
        ok = false;
        d.failReason = "peer-value-differs-controlled";
      }
    } catch (e) {
      ok = false;
      d.peerReadError = errName(e);
      d.failReason = "peer-read-threw";
    }
  };

  try {
    await browser.privacy.network.peerConnectionEnabled.set({
      value: policy.peerConnectionEnabled
    });
    d.peerSet = "resolved";
    // set() gives no reliable signal that the value actually took effect — the
    // WebExtension typings resolve it as void, and it can be a silent no-op when
    // the setting already holds, an enterprise policy wins, or another extension
    // controls it. Verify the EFFECTIVE state is safe either way (fail-closed):
    // a readback disagreement flips `ok` to false regardless of what set() did.
    await verifyPeerConnectionReadback();
  } catch (e) {
    d.peerSet = `threw:${errName(e)}`;
    await verifyPeerConnectionReadback();
  }

  try {
    // Not all builds expose this typed; guard defensively.
    const net = browser.privacy.network as unknown as {
      webRTCIPHandlingPolicy?: {
        set(d: { value: string }): Promise<void>;
        get(d: Record<string, never>): Promise<{ value: string; levelOfControl: string }>;
      };
    };
    if (net.webRTCIPHandlingPolicy) {
      await net.webRTCIPHandlingPolicy.set({
        value: policy.webRTCIPHandlingPolicy
      });
      d.handlingSet = "resolved";
      try {
        const h = await net.webRTCIPHandlingPolicy.get({});
        d.handlingRead = { value: h.value, levelOfControl: String(h.levelOfControl) };
      } catch (e) {
        d.handlingReadError = errName(e);
      }
    }
  } catch (e) {
    d.handlingSet = `threw:${errName(e)}`;
    // Swallow: webRTCIPHandlingPolicy is defense-in-depth on top of
    // peerConnectionEnabled=false (the primary leak control). A missing or
    // locked handling policy is less critical than peerConnectionEnabled.
    // Not counted as ok=false since peerConnectionEnabled is the decisive gate.
  }

  d.ok = ok;
  if (diag) diag(d);
  return ok;
}
