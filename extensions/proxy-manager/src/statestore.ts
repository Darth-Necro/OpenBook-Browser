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

/** A fail-closed state: block all traffic; never direct. `webRtcControlFailed`
 * true keeps the proxied path blocked too. */
function failClosed(choice: ConnectionChoice): ProxyManagerState {
  return {
    ...DEFAULT_STATE,
    connectionChoice: choice,
    proxyEnabled: false,
    proxy: null,
    killSwitch: true,
    health: "unknown",
    consecutiveFailures: 0,
    webRtcControlFailed: true
  };
}

/**
 * Turn a raw stored value (from browser.storage) into a trusted state, with
 * STRICT whole-record validation + explicit migration (T2-03).
 *
 * Invariant: direct browsing (killSwitch off, no proxy) is reachable ONLY from
 * an explicit, coherent `connectionChoice === "normal"`. A parser failure — a
 * non-boolean `proxyEnabled`, an enabled-but-null proxy, an unknown schema
 * version, or an inconsistent choice — is NEVER consent to direct access; it is
 * treated as corrupt and fails closed.
 *
 * @param raw     the stored value (undefined when the key was absent)
 * @param present whether the storage key existed at all
 */
export function parseStoredState(raw: unknown, present: boolean): ParsedState {
  // No stored value: a genuinely fresh profile. Fail-closed defaults.
  if (!present || raw === undefined) {
    return { state: { ...DEFAULT_STATE }, isFresh: true, corrupt: false };
  }
  // A value exists but is not even an object: damaged EXISTING profile.
  if (!isObj(raw)) {
    return { state: failClosed("unset"), isFresh: false, corrupt: true };
  }

  const issues: string[] = [];
  const has = (k: string): boolean => k in raw && raw[k] !== undefined;

  // connectionChoice — must be a valid enum if present.
  let choice: ConnectionChoice = "unset";
  if (has("connectionChoice")) {
    if (typeof raw["connectionChoice"] === "string" && VALID_CHOICE.has(raw["connectionChoice"])) {
      choice = raw["connectionChoice"] as ConnectionChoice;
    } else {
      issues.push("connectionChoice");
    }
  }

  // schemaVersion — a known integer 1..current. Newer/unknown/garbage => corrupt
  // (we cannot safely interpret a future shape). Older is an accepted legacy
  // version and migrates forward.
  if (has("schemaVersion")) {
    const sv = raw["schemaVersion"];
    if (typeof sv !== "number" || !Number.isInteger(sv) || sv < 1 || sv > STATE_SCHEMA_VERSION) {
      issues.push("schemaVersion");
    }
  }

  // proxyEnabled / killSwitch — must be booleans if present (a string "yes" is
  // corrupt, NOT a silent false).
  let proxyEnabled = false;
  if (has("proxyEnabled")) {
    if (typeof raw["proxyEnabled"] === "boolean") proxyEnabled = raw["proxyEnabled"];
    else issues.push("proxyEnabled");
  }
  let killSwitchStored = true;
  if (has("killSwitch")) {
    if (typeof raw["killSwitch"] === "boolean") killSwitchStored = raw["killSwitch"];
    else issues.push("killSwitch");
  }

  // health / consecutiveFailures / webRtcControlFailed — validated (then
  // overridden to a safe re-probe posture); wrong types are corrupt.
  if (has("health") && !(typeof raw["health"] === "string" && VALID_HEALTH.has(raw["health"]))) {
    issues.push("health");
  }
  if (has("consecutiveFailures")) {
    const cf = raw["consecutiveFailures"];
    if (typeof cf !== "number" || !Number.isInteger(cf) || cf < 0) issues.push("consecutiveFailures");
  }
  if (has("webRtcControlFailed") && typeof raw["webRtcControlFailed"] !== "boolean") {
    issues.push("webRtcControlFailed");
  }

  // proxy — structurally + semantically valid if present.
  const rawProxyPresent = raw["proxy"] !== null && raw["proxy"] !== undefined;
  const proxy = parseProxy(raw["proxy"]);
  if (rawProxyPresent && proxy === null) issues.push("proxy");

  // Cross-field consistency.
  if (proxyEnabled && proxy === null) issues.push("enabled-without-proxy");
  // "proxy" needs a configured endpoint. It may be DISABLED (an explicit
  // "paused" state: config kept, traffic blocked until the user either
  // re-enables it or explicitly chooses normal browsing).
  if (choice === "proxy" && proxy === null) issues.push("choice-proxy-inconsistent");
  // "normal" may keep a saved-but-DISABLED proxy config, never an enabled one.
  if (choice === "normal" && proxyEnabled) issues.push("choice-normal-inconsistent");

  if (issues.length > 0) {
    // Preserve a VALID choice for the error UI; else unset. Always fail closed —
    // never fall through to direct on a parser failure.
    const preserved: ConnectionChoice =
      typeof raw["connectionChoice"] === "string" && VALID_CHOICE.has(raw["connectionChoice"])
        ? (raw["connectionChoice"] as ConnectionChoice)
        : "unset";
    return { state: failClosed(preserved), isFresh: false, corrupt: true };
  }

  // Trusted record. Direct is ONLY reachable via explicit "normal".
  let killSwitch: boolean;
  let finalProxyEnabled: boolean;
  let finalProxy: ProxyConfig | null;
  let finalChoice: ConnectionChoice = choice;
  if (choice === "normal") {
    // Direct browsing stays reachable only from "normal", but a kill switch the
    // user saved under "normal" is an explicit BLOCKED state and must survive a
    // reload: the loader never weakens protection the user saved. (A record
    // with no killSwitch key is the legacy "normal" shape and means direct.)
    killSwitch = has("killSwitch") ? killSwitchStored : false;
    finalProxyEnabled = false;
    finalProxy = proxy; // saved-but-unused config is retained
  } else if (choice === "proxy" && proxy !== null && !proxyEnabled) {
    // Explicit paused proxy: config retained, traffic blocked. Direct is never
    // reachable from here, whatever killSwitch was stored.
    killSwitch = true;
    finalProxyEnabled = false;
    finalProxy = proxy;
  } else if (proxy !== null && proxyEnabled) {
    // Explicit "proxy", or legacy "unset" carrying a valid enabled proxy
    // (documented migration path): keep the proxy; health is forced unknown so
    // fail-closed blocks until a fresh probe proves the current path.
    killSwitch = killSwitchStored;
    finalProxyEnabled = true;
    finalProxy = proxy;
  } else if (choice === "unset" && proxy !== null) {
    // Legacy v1 record (no connectionChoice) with a saved but DISABLED proxy.
    // Dropping the config would silently destroy it (and the next derived write
    // would persist the loss). Migrate to the explicit PAUSED state: config
    // retained, traffic blocked, direct never reachable (whatever killSwitch
    // was stored); the user re-enables it or explicitly chooses normal.
    killSwitch = true;
    finalProxyEnabled = false;
    finalProxy = proxy;
    finalChoice = "proxy";
  } else {
    // "unset" with no usable proxy: onboarding, fail-closed (NOT direct).
    killSwitch = true;
    finalProxyEnabled = false;
    finalProxy = null;
  }

  const state: ProxyManagerState = {
    schemaVersion: STATE_SCHEMA_VERSION,
    connectionChoice: finalChoice,
    proxyEnabled: finalProxyEnabled,
    proxy: finalProxy,
    killSwitch,
    // NEVER trust a persisted "healthy": force unknown + reset the counter.
    health: "unknown",
    consecutiveFailures: 0,
    // WebRTC enforcement must be re-verified after load.
    webRtcControlFailed: true
  };
  return { state, isFresh: false, corrupt: false };
}

/**
 * Derive the explicit connection mode (proposal §8) from state + flags. PURE.
 * `corrupt` (from parseStoredState) forces "config-error".
 */
export function connectionMode(
  state: ProxyManagerState,
  corrupt = false,
  routingBlocked = false
): ConnectionMode {
  const mode = rawMode(state, corrupt);
  if (!routingBlocked) return mode;
  // The mode must describe what routing REALLY does. When the effective routing
  // decision (live state AND acknowledged state AND the safety latch) blocks,
  // never report a mode that implies traffic flows.
  if (mode === "normal") return "blocked";
  if (mode === "proxy-active") return "proxy-blocked";
  return mode;
}

function rawMode(state: ProxyManagerState, corrupt: boolean): ConnectionMode {
  if (corrupt) return "config-error";
  const hasProxy = state.proxyEnabled && state.proxy !== null;
  if (state.connectionChoice === "unset" && !hasProxy && state.killSwitch) {
    return "unconfigured";
  }
  if (!hasProxy) {
    if (state.connectionChoice === "proxy" && state.proxy !== null) return "proxy-paused";
    if (state.connectionChoice === "normal" && state.killSwitch) return "blocked";
    // No proxy: either explicit normal browsing, or kill-switch-with-no-proxy.
    return state.killSwitch ? "config-error" : "normal";
  }
  // Proxy configured.
  if (state.health === "healthy" && !state.webRtcControlFailed) return "proxy-active";
  if (state.health === "unknown" || state.health === "degraded") return "proxy-connecting";
  return "proxy-blocked";
}

/**
 * The reason a state must NOT be written, or null when it is safe to persist.
 * PURE. Every write path runs the next state through the loader's own
 * validation (parseStoredState) and refuses anything the loader would reject or
 * silently alter in a protection-relevant field, so the runtime can never
 * persist a state that a restart would reinterpret.
 */
export function unloadableReason(next: ProxyManagerState): string | null {
  const parsed = parseStoredState(next, true);
  if (parsed.corrupt) return "rejected-by-loader";
  const a = parsed.state;
  if (a.connectionChoice !== next.connectionChoice) return "choice-changed-by-loader";
  if (a.proxyEnabled !== next.proxyEnabled) return "enabled-changed-by-loader";
  if (a.killSwitch !== next.killSwitch) return "killswitch-changed-by-loader";
  const p = a.proxy;
  const q = next.proxy;
  if ((p === null) !== (q === null)) return "proxy-changed-by-loader";
  if (p !== null && q !== null) {
    if (p.type !== q.type || p.host !== q.host || p.port !== q.port || p.proxyDNS !== q.proxyDNS ||
        p.username !== q.username || p.checkUrl !== q.checkUrl) {
      return "proxy-changed-by-loader";
    }
  }
  return null;
}

/** True when a request would be cancelled (blocked) in this state — convenience. */
export function isBlocked(state: ProxyManagerState): boolean {
  return decideRequest(state).cancel;
}
