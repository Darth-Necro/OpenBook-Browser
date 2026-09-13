// SPDX-License-Identifier: MPL-2.0
// OpenBook Proxy — persisted-state schema validation + migration (PURE).
//
// R4-04 / proposal §8: the whole stored state must be validated against a
// schema with safe migration, and a corrupt/missing state must NEVER silently
// downgrade a protected profile to direct browsing. This module is the single
// place that turns untrusted storage bytes into a trusted ProxyManagerState.
//
// Key distinctions:
//   * ABSENT storage  => a truly fresh profile: default fail-closed state,
//     connectionChoice "unset" (onboarding will ask). isFresh=true.
//   * PRESENT but corrupt/invalid => an EXISTING profile with damaged state:
//     fail closed (block), connectionChoice preserved if readable, mode
//     "config-error". We do NOT reset to normal/direct. corrupt=true.
//   * PRESENT valid but with an invalid proxy config => null the proxy and
//     FORCE killSwitch on (block) — the user must re-choose, not silently go
//     direct.

import {
  type ProxyManagerState,
  type ProxyConfig,
  type ProxyType,
  type ConnectionChoice,
  type ConnectionMode,
  type HealthState,
  DEFAULT_STATE,
  STATE_SCHEMA_VERSION
} from "./types.js";
import { rejectProxyConfig, decideRequest } from "./failclosed.js";

export interface ParsedState {
  state: ProxyManagerState;
  /** true when there was no stored value at all (first run on this profile). */
  isFresh: boolean;
  /** true when a stored value existed but could not be trusted (block + warn). */
  corrupt: boolean;
}

const VALID_TYPES: ReadonlySet<string> = new Set(["socks", "socks4", "http", "https"]);
const VALID_HEALTH: ReadonlySet<string> = new Set(["healthy", "degraded", "failing", "unknown"]);
const VALID_CHOICE: ReadonlySet<string> = new Set(["unset", "normal", "proxy"]);

function isObj(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** Validate a proxy sub-object structurally. Returns a clean ProxyConfig or null. */
function parseProxy(raw: unknown): ProxyConfig | null {
  if (raw === null || raw === undefined) return null;
  if (!isObj(raw)) return null;
  const type = raw["type"];
  const host = raw["host"];
  const port = raw["port"];
  const proxyDNS = raw["proxyDNS"];
  if (typeof type !== "string" || !VALID_TYPES.has(type)) return null;
  if (typeof host !== "string") return null;
  if (typeof port !== "number" || !Number.isInteger(port)) return null;
  if (typeof proxyDNS !== "boolean") return null;
  const cfg: ProxyConfig = {
    type: type as ProxyType,
    host,
    port,
    proxyDNS
  };
  if (typeof raw["username"] === "string") cfg.username = raw["username"];
  if (typeof raw["checkUrl"] === "string") cfg.checkUrl = raw["checkUrl"];
  // Final semantic validation (rejects e.g. SOCKS without proxyDNS, bad port).
  if (rejectProxyConfig(cfg) !== null) return null;
  return cfg;
}

/**
 * Turn a raw stored value (from browser.storage) into a trusted state.
 *
 * @param raw     the stored value (undefined when the key was absent)
 * @param present whether the storage key existed at all
 */
export function parseStoredState(raw: unknown, present: boolean): ParsedState {
  // No stored value: a genuinely fresh profile. Fail-closed defaults; the
  // onboarding flow will record the user's explicit choice.
  if (!present || raw === undefined) {
    return { state: { ...DEFAULT_STATE }, isFresh: true, corrupt: false };
  }

  // A value exists but is not even an object: this is a damaged EXISTING
  // profile. Fail closed; do NOT reset to direct. Surface as config-error.
  if (!isObj(raw)) {
    return {
      state: { ...DEFAULT_STATE, connectionChoice: "unset" },
      isFresh: false,
      corrupt: true
    };
  }

  // Read the connection choice defensively (preserve a valid one).
  const choice: ConnectionChoice = VALID_CHOICE.has(raw["connectionChoice"] as string)
    ? (raw["connectionChoice"] as ConnectionChoice)
    : "unset";

  // Validate the individual fields, coercing to fail-closed on anything odd.
  const proxyEnabled = raw["proxyEnabled"] === true;
  let killSwitch = raw["killSwitch"] === false ? false : true; // default closed
  const proxy = parseProxy(raw["proxy"]);
  const rawProxyPresent = raw["proxy"] !== null && raw["proxy"] !== undefined;

  // If a proxy was stored but failed validation, that is a damaged protected
  // config: force fail-closed and mark corrupt. Never silently go direct.
  let corrupt = false;
  if (rawProxyPresent && proxy === null) {
    corrupt = true;
    killSwitch = true;
  }
  // A "normal" choice with no proxy is a legitimate direct posture.
  // But a "proxy"/protected choice with proxyEnabled and no usable proxy must
  // block (killSwitch stays true) rather than fall through to direct.
  if (choice === "proxy" && (proxy === null || !proxyEnabled)) {
    killSwitch = true;
  }

  // NEVER trust a persisted "healthy": the path may have died while closed.
  // Force health unknown and reset the failure counter (fail-closed re-probes).
  const health: HealthState = "unknown";

  const state: ProxyManagerState = {
    schemaVersion: STATE_SCHEMA_VERSION,
    connectionChoice: choice,
    proxyEnabled: proxy === null ? false : proxyEnabled,
    proxy,
    killSwitch,
    health,
    consecutiveFailures: 0,
    // WebRTC enforcement must be re-verified after load; start unverified so the
    // proxied path blocks until an enforcement pass confirms it.
    webRtcControlFailed: true
  };
  return { state, isFresh: false, corrupt };
}

/**
 * Derive the explicit connection mode (proposal §8) from state + flags. PURE.
 * `corrupt` (from parseStoredState) forces "config-error".
 */
export function connectionMode(state: ProxyManagerState, corrupt = false): ConnectionMode {
  if (corrupt) return "config-error";
  const hasProxy = state.proxyEnabled && state.proxy !== null;
  if (state.connectionChoice === "unset" && !hasProxy && state.killSwitch) {
    return "unconfigured";
  }
  if (!hasProxy) {
    // No proxy: either explicit normal browsing, or kill-switch-with-no-proxy.
    return state.killSwitch ? "config-error" : "normal";
  }
  // Proxy configured.
  if (state.health === "healthy" && !state.webRtcControlFailed) return "proxy-active";
  if (state.health === "unknown" || state.health === "degraded") return "proxy-connecting";
  return "proxy-blocked";
}

/** True when a request would be cancelled (blocked) in this state — convenience. */
export function isBlocked(state: ProxyManagerState): boolean {
  return decideRequest(state).cancel;
}
