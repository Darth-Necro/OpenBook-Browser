// SPDX-License-Identifier: MPL-2.0
// OpenBook Proxy — persistent background. Wires the four leak controls together.
//
//   1. WebRTC  — a SERIALIZED, epoch-versioned enforcement controller
//      (enforcement.ts) applies webrtcPolicyFor(state) and only ever writes the
//      result of the CURRENT configuration epoch, so a stale apply can never
//      clear a current failure (R4-04). A peerConnectionEnabled.onChange
//      listener catches competing-controller drift immediately.
//   2. DNS     — proxyDNS:true via the proxy.onRequest handler (proxy.ts).
//   3. IPv6    — warning surfaced in the popup (ipv6WarningFor); pref-backed.
//   4. FAIL-CLOSED — a BLOCKING webRequest.onBeforeRequest listener that cancels
//      every request whenever decideRequest(state).cancel is true, plus a
//      periodic health-check that flips health and re-evaluates.
//
// Persisted state is validated + migrated by statestore.parseStoredState — a
// missing state is a fresh profile (fail-closed), a corrupt state blocks (never
// silently reset to direct), and an invalid saved proxy forces the kill switch.

import {
  type ProxyManagerState,
  type ProxyConfig,
  type ProbeResult,
  DEFAULT_STATE
} from "./types.js";
import {
  decideRequest,
  isProbeRequest,
  nextHealthState,
  rejectProxyConfig
} from "./failclosed.js";
import { parseStoredState, connectionMode } from "./statestore.js";
import { WebRtcEnforcement } from "./enforcement.js";
import { installProxyHandler } from "./proxy.js";
import { applyWebRtcPolicy, webrtcPolicyFor } from "./leakcontrols.js";

const STORAGE_KEY = "proxyManagerState";
/** Health-check cadence (ms). */
const PROBE_INTERVAL_MS = 15_000;
/** Probe timeout (ms). */
const PROBE_TIMEOUT_MS = 5_000;

let state: ProxyManagerState = { ...DEFAULT_STATE };
/** True when the persisted state existed but was corrupt (surface as error). */
let stateCorrupt = false;
let probeTimer: ReturnType<typeof setInterval> | null = null;
/**
 * Exact URL of the probe currently in flight (carries a fresh random nonce),
 * or null. The blocking listener exempts ONLY this URL from extension context
 * (isProbeRequest) — and the proxy handler still routes it through the proxy.
 */
let activeProbeUrl: string | null = null;
/** AbortController of the in-flight probe, so a config change can cancel it. */
let activeProbeController: AbortController | null = null;
/**
 * Bumped whenever the proxy config changes. A probe captures the epoch when it
 * starts; if it changes before the probe resolves, the result is discarded so
 * an OLD proxy's probe can never mark a freshly-configured proxy "healthy"
 * (stale-probe race). Invariant 2.
 */
let configEpoch = 0;

function getState(): ProxyManagerState {
  return state;
}

async function persist(): Promise<void> {
  try {
    await browser.storage.local.set({ [STORAGE_KEY]: state });
  } catch (e) {
    // A storage failure must never open the fail-closed gate: in-memory state
    // continues to apply. Log so the user (or a developer) can diagnose why
    // settings are not persisting across restarts.
    console.warn("[openbook-proxy] state persist failed:", e);
  }
}

// --- WebRTC enforcement controller (leak control 1) -------------------------
// The controller reads the CURRENT state's policy on demand, applies+verifies it
// via applyWebRtcPolicy, and records the verified/unverified result — but only
// for the latest configuration epoch (stale results discarded).
const enforcement = new WebRtcEnforcement({
  policyForCurrentState: () => webrtcPolicyFor(state),
  applyPolicy: (policy) => applyWebRtcPolicy(policy),
  setControlFailed: async (failed: boolean) => {
    if (state.webRtcControlFailed !== failed) {
      state = { ...state, webRtcControlFailed: failed };
      await persist();
    }
  }
});

async function loadState(): Promise<void> {
  try {
    const got = await browser.storage.local.get(STORAGE_KEY);
    const present = Object.prototype.hasOwnProperty.call(got, STORAGE_KEY);
    const parsed = parseStoredState(got[STORAGE_KEY], present);
    state = parsed.state;
    stateCorrupt = parsed.corrupt;
    if (parsed.corrupt) {
      console.warn(
        "[openbook-proxy] stored state was corrupt; failing closed and awaiting user action (never reset to direct)."
      );
    }
  } catch (e) {
    // Storage read failed entirely: treat like a corrupt EXISTING profile —
    // fail closed, do not assume a fresh direct-browsing profile.
    console.warn("[openbook-proxy] state load failed; failing closed:", e);
    state = { ...DEFAULT_STATE, connectionChoice: "unset" };
    stateCorrupt = true;
  }
}

/**
 * Pure-ish classifier kept tiny: turn a fetch outcome into a ProbeResult.
 */
function classifyProbe(ok: boolean, errored: boolean): ProbeResult {
  if (errored) return "fail";
  return ok ? "ok" : "fail";
}

/**
 * Health-check: fetch the user-configured check URL THROUGH the proxy. Without
 * a user-supplied checkUrl no probe runs at all: health stays unproven and
 * traffic stays blocked, and the popup says why. OpenBook ships no default
 * probe endpoint (invariant 1).
 */
async function runProbe(): Promise<void> {
  if (!state.proxyEnabled || state.proxy === null) {
    return;
  }
  const checkUrl = state.proxy.checkUrl;
  if (!checkUrl) {
    return; // unprovable -> stays blocked; surfaced in the popup
  }
  if (activeProbeUrl !== null) {
    return; // one probe at a time; the nonce exemption is single-use
  }
  const epoch = configEpoch;
  const nonce = crypto.getRandomValues(new Uint32Array(4)).join("-");
  let probeUrl: string;
  try {
    const u = new URL(checkUrl);
    u.searchParams.set("openbook-probe", nonce);
    u.hash = "";
    probeUrl = u.toString();
  } catch {
    return; // invalid stored URL: unprovable -> stays blocked
  }
  let ok = false;
  let errored = false;
  const controller = new AbortController();
  const t = setTimeout(() => controller.abort(), PROBE_TIMEOUT_MS);
  activeProbeUrl = probeUrl;
  activeProbeController = controller;
  try {
    const res = await fetch(probeUrl, {
      method: "HEAD",
      cache: "no-store",
      signal: controller.signal
    });
    ok = res.ok;
  } catch {
    errored = true;
  } finally {
    activeProbeUrl = null;
    activeProbeController = null;
    clearTimeout(t);
  }
  // Stale-probe guard: the proxy config was replaced while this probe ran, so
  // it measured the OLD path. Discard and re-probe the CURRENT config.
  if (epoch !== configEpoch) {
    void runProbe();
    return;
  }
  const probe = classifyProbe(ok, errored);
  // Re-verify WebRTC enforcement for the current config BEFORE committing a
  // health value that could permit proxied traffic.
  await enforcement.request();
  // Ownership recheck AFTER the enforcement await (T2-02): the configuration
  // could have changed while we probed OR while enforcement ran. A probe of
  // proxy A must NEVER certify a now-current proxy B. If the generation moved,
  // discard this result entirely (no state mutation) and re-probe B.
  if (epoch !== configEpoch) {
    void runProbe();
    return;
  }
  const next = nextHealthState(state, probe);
  state = { ...state, health: next.health, consecutiveFailures: next.consecutiveFailures };
  await persist();
}

function startProbeLoop(): void {
  if (probeTimer) clearInterval(probeTimer);
  probeTimer = setInterval(() => {
    void runProbe();
  }, PROBE_INTERVAL_MS);
}

// --- Effective-setting drift observation (leak control 1, backstop) ---------
// BrowserSetting.onChange fires when the effective peerConnectionEnabled value
// changes (e.g. a competing extension or a settings write). It does NOT observe
// about:config edits — so it is a fast signal, not the whole design: the
// periodic probe-driven re-verification above and the policy-locked pref remain
// the backstop. On drift we mark enforcement unverified (block in protected
// mode) and re-assert.
function installDriftListener(): void {
  try {
    const net = browser.privacy?.network as unknown as {
      peerConnectionEnabled?: {
        onChange?: {
          addListener(cb: (d: { value: boolean; levelOfControl: string }) => void): void;
        };
      };
    };
    net?.peerConnectionEnabled?.onChange?.addListener((details) => {
      void enforcement.onDrift(details.value);
    });
  } catch (e) {
    // API not available in this build: enforcement still re-verifies on every
    // probe. Log for diagnosis.
    console.warn("[openbook-proxy] peerConnectionEnabled.onChange unavailable:", e);
  }
}

// --- Fail-closed blocking listener (leak control 4) -------------------------
function onBeforeRequest(
  details: browser.webRequest._OnBeforeRequestDetails
): browser.webRequest.BlockingResponse {
  if (isProbeRequest({ url: details.url, tabId: details.tabId }, activeProbeUrl)) {
    return { cancel: false };
  }
  const decision = decideRequest(state);
  return { cancel: decision.cancel };
}

function installFailClosed(): void {
  browser.webRequest.onBeforeRequest.addListener(
    onBeforeRequest,
    { urls: ["<all_urls>"] },
    ["blocking"]
  );
}

// --- Popup/messaging API ----------------------------------------------------
type PopupMessage =
  | { cmd: "getState" }
  | { cmd: "setProxy"; proxy: ProxyConfig | null; proxyEnabled: boolean }
  | { cmd: "setKillSwitch"; killSwitch: boolean }
  | { cmd: "chooseNormal" } // first-run "Start Browsing": explicit normal/direct
  | { cmd: "probeNow" };

/** Common state fields shared by success and failure responses (NO `ok` key,
 * so spreading it can never overwrite the discriminant — T2-01). */
function baseResponse(): { state: ProxyManagerState; mode: ReturnType<typeof connectionMode>; corrupt: boolean } {
  return { state, mode: connectionMode(state, stateCorrupt), corrupt: stateCorrupt };
}
function okResponse(): { ok: true } & ReturnType<typeof baseResponse> {
  return { ok: true, ...baseResponse() };
}
function errResponse(error: string): { ok: false; error: string } & ReturnType<typeof baseResponse> {
  return { ok: false, error, ...baseResponse() };
}

async function handleMessage(msg: PopupMessage): Promise<unknown> {
  switch (msg.cmd) {
    case "getState":
      return okResponse();
    case "setProxy": {
      const reason = rejectProxyConfig(msg.proxy);
      if (reason !== null) {
        // Rejected config: the caller MUST see ok:false and the real reason.
        return errResponse(reason);
      }
      configEpoch++;
      if (activeProbeController) activeProbeController.abort();
      state = {
        ...state,
        proxy: msg.proxy,
        proxyEnabled: msg.proxyEnabled,
        // Configuring a proxy is the explicit "proxy" connection choice.
        connectionChoice: msg.proxy !== null && msg.proxyEnabled ? "proxy" : state.connectionChoice,
        // Reset health on reconfiguration: must re-prove the path. Until the
        // next successful probe, fail-closed treats it as not-yet-safe.
        health: "unknown",
        consecutiveFailures: 0,
        // Entering/altering a protected config: enforcement is unverified until
        // a fresh apply confirms it (pending transitions block in protected mode).
        webRtcControlFailed: true
      };
      stateCorrupt = false;
      await persist();
      await enforcement.request();
      void runProbe();
      return okResponse();
    }
    case "setKillSwitch":
      state = { ...state, killSwitch: msg.killSwitch };
      await persist();
      await enforcement.request();
      return okResponse();
    case "chooseNormal":
      // Explicit first-run choice: normal/direct browsing with hardening. This
      // is a deliberate user decision (distinct from an invalid-config
      // fallback), so the kill switch is turned off and the choice recorded.
      state = {
        ...state,
        connectionChoice: "normal",
        proxyEnabled: false,
        proxy: null,
        killSwitch: false,
        health: "unknown",
        consecutiveFailures: 0
      };
      stateCorrupt = false;
      await persist();
      await enforcement.request();
      return okResponse();
    case "probeNow":
      await runProbe();
      return okResponse();
    default:
      return { ok: false, error: "invalid-request" };
  }
}

browser.runtime.onMessage.addListener(
  (message: unknown, sender: browser.runtime.MessageSender) => {
    // Only accept messages from this extension's own pages (the popup). The
    // extension ships no content scripts and no externally_connectable, but
    // defense-in-depth: a message that mutates the fail-closed state must never
    // be honored from a content script or a second extension. sender.id is set
    // by the browser and unforgeable.
    if (sender.id !== browser.runtime.id) {
      return Promise.resolve({ ok: false, error: "forbidden" });
    }
    return handleMessage(message as PopupMessage).catch((e: unknown) => ({
      ok: false,
      error: "internal",
      message: e instanceof Error ? e.message : String(e)
    }));
  }
);

// --- Boot -------------------------------------------------------------------
// ORDER MATTERS (invariant 2): the blocking listener and the proxy handler are
// registered SYNCHRONOUSLY at module top level, BEFORE any await. The default
// in-memory state is fail-closed (killSwitch on), so requests racing extension
// startup (e.g. session restore) are blocked, never allowed direct. Loading
// persisted state happens after — by then the gate is already up.

installProxyHandler(getState, (details) => isProbeRequest(details, activeProbeUrl));
installFailClosed();
installDriftListener();

// First-run welcome (T2-04): on fresh install, open the local welcome surface so
// the user makes the explicit Start Browsing / Configure Proxy choice. Guarded
// and feature-detected; failure here never affects the fail-closed gate.
function installWelcomeOnFirstRun(): void {
  try {
    browser.runtime.onInstalled?.addListener?.((details: { reason?: string }) => {
      if (details && details.reason === "install") {
        try {
          void browser.tabs?.create?.({ url: browser.runtime.getURL("welcome.html") });
        } catch (e) {
          console.warn("[openbook-proxy] could not open welcome page:", e);
        }
      }
    });
  } catch (e) {
    console.warn("[openbook-proxy] onInstalled unavailable:", e);
  }
}
installWelcomeOnFirstRun();

async function init(): Promise<void> {
  await loadState();
  // Verify WebRTC enforcement for the loaded state before proving the path.
  await enforcement.request();
  // Prove the path NOW rather than trusting persisted health. Until this
  // resolves, health is "unknown" and fail-closed blocks — so there is no
  // window where stale "healthy" permits traffic.
  await runProbe();
  startProbeLoop();
}

void init();

// Exported for tests (never imported by the extension runtime).
export { handleMessage, getState, enforcement, loadState };
