// SPDX-License-Identifier: MPL-2.0
// OpenBook Proxy — persistent background. Wires the four leak controls together.
//
//   1. WebRTC  — applyWebRtcPolicy(webrtcPolicyFor(state)) on every state change.
//   2. DNS     — proxyDNS:true via the proxy.onRequest handler (proxy.ts).
//   3. IPv6    — warning surfaced in the popup (ipv6WarningFor); pref-backed.
//   4. FAIL-CLOSED — a BLOCKING webRequest.onBeforeRequest listener that cancels
//      every request whenever decideRequest(state).cancel is true, plus a
//      periodic health-check that flips health and re-evaluates.
//
// Pure decisions live in failclosed.ts / leakcontrols.ts / proxy.ts.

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
import { installProxyHandler } from "./proxy.js";
import { applyWebRtcPolicy, webrtcPolicyFor } from "./leakcontrols.js";

const STORAGE_KEY = "proxyManagerState";
/** Health-check cadence (ms). */
const PROBE_INTERVAL_MS = 15_000;
/** Probe timeout (ms). */
const PROBE_TIMEOUT_MS = 5_000;

let state: ProxyManagerState = { ...DEFAULT_STATE };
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

async function loadState(): Promise<void> {
  try {
    const got = await browser.storage.local.get(STORAGE_KEY);
    const saved = got[STORAGE_KEY] as Partial<ProxyManagerState> | undefined;
    // NEVER trust a persisted "healthy": the proxy may have died while the
    // browser was closed. Force health back to "unknown" (fail-closed blocks
    // until init() re-probes and proves the path). consecutiveFailures resets
    // too — the prior count measured a since-ended session.
    // webRtcControlFailed resets to false: applyState() in init() will re-set it.
    if (saved) {
      const loaded: ProxyManagerState = {
        ...DEFAULT_STATE,
        ...saved,
        health: "unknown",
        consecutiveFailures: 0,
        webRtcControlFailed: false
      };
      // Re-validate the saved proxy config at the input boundary: a stored
      // config from an older version (or a corrupted write) could carry an
      // invalid type ("direct"), missing proxyDNS, or out-of-range port that
      // would bypass the fail-closed invariant. Reject and null it out rather
      // than let an unvalidated config reach the proxy handler.
      if (loaded.proxy !== null && rejectProxyConfig(loaded.proxy) !== null) {
        loaded.proxy = null;
        loaded.proxyEnabled = false;
        // A user who had proxyEnabled=true with killSwitch=false expected a
        // proxy to be active. Silently nulling the proxy would authorize direct
        // browsing without a new user decision — that is NOT what the saved
        // kill-switch state represented. Force it closed: the user must
        // explicitly choose direct mode after the config error is visible.
        loaded.killSwitch = true;
      }
      state = loaded;
    }
  } catch {
    state = { ...DEFAULT_STATE };
  }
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

/** Re-apply side effects that depend on state (WebRTC). */
async function applyState(): Promise<void> {
  const ok = await applyWebRtcPolicy(webrtcPolicyFor(state));
  // If WebRTC policy could not be confirmed applied, record the failure in state
  // so displayStatus() can downgrade "protected" to "leaky" — we must not claim
  // full protection when a leak control is unverified.
  if (state.webRtcControlFailed !== !ok) {
    state = { ...state, webRtcControlFailed: !ok };
  }
}

/**
 * Pure-ish classifier kept tiny: turn a fetch outcome into a ProbeResult.
 * Exported for tests via the failclosed/types modules is unnecessary; the
 * fetch itself is the only impure part.
 */
function classifyProbe(ok: boolean, errored: boolean): ProbeResult {
  if (errored) return "fail";
  return ok ? "ok" : "fail";
}

/**
 * Health-check: fetch the user-configured check URL THROUGH the proxy (the
 * proxy handler routes the active probe via the configured endpoint even
 * while health is unproven — that is the point of the probe). A failure means
 * the path is down → fail-closed blocks. Without a user-supplied checkUrl no
 * probe runs at all: health stays unproven and traffic stays blocked, and the
 * popup says why. OpenBook ships no default probe endpoint (invariant 1).
 */
async function runProbe(): Promise<void> {
  // Only probe when a proxy is enabled+configured; otherwise health is moot.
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
  // Snapshot the config epoch: if it changes while this probe is in flight, the
  // probe measured a now-replaced proxy and its result must be discarded.
  const epoch = configEpoch;
  // Per-probe random nonce: makes the exempted URL unguessable by pages and
  // doubles as a cache-buster.
  const nonce = crypto.getRandomValues(new Uint32Array(4)).join("-");
  let probeUrl: string;
  try {
    const u = new URL(checkUrl);
    u.searchParams.set("openbook-probe", nonce);
    // The fragment is never sent over the wire, so Firefox's webRequest/proxy
    // details.url omits it — keeping it here would make activeProbeUrl differ
    // from details.url, the exact-match exemption would miss, and the probe
    // would cancel itself (health could never go healthy). Drop it.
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
  // it measured the OLD path. Discard the result (never let it mark the new
  // config healthy) and re-probe the CURRENT config.
  if (epoch !== configEpoch) {
    void runProbe();
    return;
  }
  const probe = classifyProbe(ok, errored);
  const next = nextHealthState(state, probe);
  state = { ...state, health: next.health, consecutiveFailures: next.consecutiveFailures };
  await persist();
  await applyState();
}

function startProbeLoop(): void {
  if (probeTimer) clearInterval(probeTimer);
  probeTimer = setInterval(() => {
    void runProbe();
  }, PROBE_INTERVAL_MS);
}

// --- Fail-closed blocking listener (leak control 4) -------------------------

function onBeforeRequest(
  details: browser.webRequest._OnBeforeRequestDetails
): browser.webRequest.BlockingResponse {
  // The single deliberate exemption: the in-flight health probe (nonce URL,
  // extension context). It is exempt from CANCELLATION only — the proxy
  // handler still routes it through the proxy, so it cannot leak direct.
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
  | { cmd: "probeNow" };

async function handleMessage(msg: PopupMessage): Promise<unknown> {
  switch (msg.cmd) {
    case "getState":
      return { ok: true, state };
    case "setProxy": {
      // The background is the authority: re-validate the incoming config rather
      // than trusting the popup's validation. Reject fail-open before mutating
      // any state.
      const reason = rejectProxyConfig(msg.proxy);
      if (reason !== null) {
        return { ok: false, error: reason, state };
      }
      // New config epoch: invalidate any in-flight probe (it measured the old
      // proxy) and cancel it so the new path is probed promptly.
      configEpoch++;
      if (activeProbeController) activeProbeController.abort();
      state = {
        ...state,
        proxy: msg.proxy,
        proxyEnabled: msg.proxyEnabled,
        // Reset health on reconfiguration: must re-prove the path. Until the
        // next successful probe, fail-closed treats it as not-yet-safe.
        health: "unknown",
        consecutiveFailures: 0
      };
      await persist();
      await applyState();
      void runProbe();
      return { ok: true, state };
    }
    case "setKillSwitch":
      state = { ...state, killSwitch: msg.killSwitch };
      await persist();
      await applyState();
      return { ok: true, state };
    case "probeNow":
      await runProbe();
      return { ok: true, state };
    default:
      return { ok: false, error: "invalid-request" };
  }
}

browser.runtime.onMessage.addListener(
  (message: unknown, sender: browser.runtime.MessageSender) => {
    // Only accept messages from this extension's own pages (the popup). The
    // extension ships no content scripts and no externally_connectable, but
    // defense-in-depth: a message that mutates the fail-closed state
    // (setProxy/setKillSwitch) must never be honored from a content script or a
    // second extension. sender.id is set by the browser and unforgeable.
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

async function init(): Promise<void> {
  await loadState();
  await applyState();
  // Prove the path NOW rather than trusting persisted health or waiting a full
  // PROBE_INTERVAL_MS. Until this resolves, health is "unknown" and fail-closed
  // blocks — so there is no window where stale "healthy" permits traffic.
  await runProbe();
  startProbeLoop();
}

void init();
