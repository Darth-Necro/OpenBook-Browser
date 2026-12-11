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
//   5. BASE ROUTE (ADR-0048) — the browser starts every launch with all traffic
//      pointed at a dead loopback proxy (AutoConfig). baseroute.ts lifts that
//      block, through browser.proxy.settings, ONLY for a loaded, durable,
//      explicit normal-browsing choice, and keeps/re-asserts it in every other
//      state. Routing is denied whenever the verified base route is not the one
//      the current state calls for.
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
import { installProxyHandler, type RoutingView } from "./proxy.js";
import { applyWebRtcPolicy, webrtcPolicyFor } from "./leakcontrols.js";
import { BaseRouteController, wantedBaseRoute, type ProxySettingsApi } from "./baseroute.js";

const STORAGE_KEY = "proxyManagerState";
/** Health-check cadence (ms). */
const PROBE_INTERVAL_MS = 15_000;
/** Probe timeout (ms). */
const PROBE_TIMEOUT_MS = 5_000;

/**
 * Live in-memory view the fail-closed gate reads (decideRequest, the proxy
 * handler, probes). It may briefly hold a PENDING intention while its durable
 * write is in flight; on failure/supersession it is rolled back to
 * `committedState` — never to another operation's speculative value (T5-03).
 */
let state: ProxyManagerState = { ...DEFAULT_STATE };
/**
 * The last state that was DURABLY written to storage AND still current for its
 * generation when the write was acknowledged (T5-03). This is the ONLY rollback
 * anchor: a failed or superseded mutation restores exactly this, so a write
 * failure can never leave routing at an unwritten speculative choice (e.g. a
 * never-persisted "normal" that would allow-direct). Starts fail-closed.
 */
let committedState: ProxyManagerState = { ...DEFAULT_STATE };
/** True when the persisted state existed but was corrupt (surface as error). */
let stateCorrupt = false;
/**
 * Monotonic state generation (OBT4-06B / T5-03). Bumped on EVERY mutation of
 * `state` (pending or committed). The one-shot initial load captures the
 * generation before it starts; if any mutation commits while the (async) initial
 * read is in flight, the load is DISCARDED rather than allowed to clobber a newer
 * user choice back to unset/blocked. A commit is acknowledged only when its
 * generation is still the newest AND its write was durable.
 */
let stateGeneration = 0;
/**
 * Serialized durable-mutation owner (T5-03). ALL persistence — user choices,
 * the internal enforcement flag, and probe-health — is chained here so writes
 * never interleave: no two set() calls race, and each mutation composes on the
 * result of the previous one instead of a stale snapshot. Rejections are caught
 * so the chain never dies; the per-mutation promise still surfaces the error.
 */
let mutationChain: Promise<void> = Promise.resolve();
/** True once the initial load has run (or been intentionally superseded). */
let initialized = false;
/**
 * Resolves when the INITIAL persisted-state read has been applied (or has failed
 * closed). Every durable mutation waits on it, so a mutation that races startup
 * is computed over the LOADED state and can never replace a returning user's
 * saved configuration with a default-based record (review findings F2/F3).
 * loadState() never rejects: it fails closed internally.
 */
let initialLoad: Promise<void> = Promise.resolve();

/**
 * Number of proxy CONFIGURATION changes whose commit has not settled. A health
 * probe must not run while this is non-zero: setProxy bumps the configuration
 * epoch synchronously, but its commit may be queued behind another slow write,
 * so the live state can still describe the previous proxy. A probe started in
 * that window would certify a proxy that was never probed (review finding F4).
 * Only proxy changes count: a probe also verifies WebRTC enforcement, and that
 * must keep running while an unrelated write is held open (OB6-04).
 */
let pendingConfigChanges = 0;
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

// --- Transient safety certification (OB6-04) --------------------------------
// THREE things are deliberately kept apart:
//
//   1. DURABLE INTENT       — `state` / `committedState`, written through the
//                             single serialized `mutationChain` owner. Unchanged.
//   2. TRANSIENT HEALTH     — the two epoch stamps below. They are runtime
//                             signals, not user intentions, and they live
//                             OUTSIDE the persistence queue.
//   3. SYNCHRONOUS SAFETY   — `revokeSafety()` closes every protected routing
//      DENY LATCH             path in the SAME synchronous turn as the event
//                             that caused it, before any storage await.
//
// The defect: revocation used to travel through the same serialized queue as
// user preferences, and the in-memory flag only moved when that queued job
// STARTED. With any unrelated write in flight, an observed WebRTC drift left
// routing wide open until storage came back.
//
// Both stamps name a configEpoch. Because `configEpoch` is bumped the moment a
// configuration changes, a stamp naming an OLD epoch certifies nothing: an
// obsolete successful probe and a late enforcement verification can never
// certify a configuration that is no longer current.

/** configEpoch whose WebRTC enforcement was VERIFIED applied. -1 => none. */
let webRtcVerifiedEpoch = -1;
/** configEpoch whose proxy path a probe PROVED healthy. -1 => none. */
let pathProvenEpoch = -1;
/** Why the latch is currently closed (diagnostics only). */
let safetyReason = "startup";
/**
 * configEpoch captured when the enforcement controller last read the policy to
 * apply. The controller serializes run(), so this is the configuration THIS
 * verification is about; it is re-checked when the verification reports back,
 * so a verification that raced a configuration change certifies nothing.
 */
let enforcementEpoch = -1;

/**
 * True when the CURRENT configuration is fully certified: the path was proven
 * by a probe of THIS epoch AND WebRTC enforcement was verified for THIS epoch.
 */
function currentlyCertified(): boolean {
  return pathProvenEpoch === configEpoch && webRtcVerifiedEpoch === configEpoch;
}

/**
 * True when the user's configuration EXPECTS protection (a proxy is engaged,
 * the kill switch is on, or the profile has not made its first-run choice).
 *
 * The safety latch gates protected paths only. An explicit normal/direct choice
 * is not a protected path: there is no tunnel to protect, so a WebRTC drift
 * must NOT block ordinary browsing (it would break normal-mode video calls for
 * no privacy gain). Normal mode is still hardened by autoconfig/policy — that
 * hardening is browser-level and is not what this latch is about.
 */
function protectionExpected(s: ProxyManagerState): boolean {
  return s.killSwitch || s.proxyEnabled || s.connectionChoice !== "normal";
}

/**
 * The browser-level route under this extension (ADR-0048): the start-up block
 * unless every view of the state — the live intention, the last durable state,
 * and the corruption flag — says the user chose normal browsing and nothing
 * expects protection. `inPlace` is part of routingDecision(): a route that is
 * unverified, mid-change, or not what the state wants denies everything.
 */
const baseRoute = new BaseRouteController(
  () =>
    (browser.proxy as unknown as { settings?: ProxySettingsApi } | undefined)?.settings,
  () =>
    wantedBaseRoute(
      stateCorrupt || protectionExpected(state) || protectionExpected(committedState)
    )
);

/**
 * IMMEDIATE, SYNCHRONOUS safety revocation (OB6-04). Deliberately NOT routed
 * through `mutationChain`: it completes before any storage await, so a queued
 * unrelated write can never delay it.
 *
 * It (a) drops the epoch stamps, closing every protected routing path via
 * routingDecision(), and (b) invalidates the TRANSIENT runtime view in memory
 * so the popup and decideRequest() stop reporting a health that is no longer
 * believed. The durable mirror follows behind through the serialized owner;
 * routing never waits for it.
 *
 * `webRtcUnverified` distinguishes a leak-control event (drift, API failure,
 * unverifiable or stale enforcement) from a plain probe failure, so a dead
 * proxy path does not get reported as a WebRTC enforcement failure.
 */
function revokeSafety(reason: string, opts: { webRtcUnverified?: boolean } = {}): void {
  safetyReason = reason;
  pathProvenEpoch = -1;
  if (opts.webRtcUnverified) webRtcVerifiedEpoch = -1;
  const webRtcControlFailed = opts.webRtcUnverified ? true : state.webRtcControlFailed;
  if (state.health === "healthy" || state.webRtcControlFailed !== webRtcControlFailed) {
    state = { ...state, health: "unknown", webRtcControlFailed };
  }
}

/**
 * THE single authoritative effective routing decision (OB6-03). Both registered
 * callbacks — webRequest.onBeforeRequest and proxy.onRequest — are answered from
 * this one value, so they can never disagree about the same request.
 *
 * A request is allowed only when ALL FOUR agree:
 *   1. the live intention (`state`) allows it,
 *   2. the last ACKNOWLEDGED durable state (`committedState`) allows it, and
 *   3. the synchronous safety latch is open for the current configuration, and
 *   4. the browser-level base route is verified to be the one this state wants.
 *
 * (1)+(2) keep a gate-OPENING change from routing direct before its durable
 * acknowledgement: while an explicit "normal" is pending or has failed,
 * committedState is still fail-closed, so BOTH callbacks stay closed and the
 * pending window carries no direct route at all. (3) closes the protected paths
 * the instant a safety event is observed, without waiting for storage.
 */
function routingDecision(): RoutingView {
  const blocked =
    decideRequest(state).cancel ||
    decideRequest(committedState).cancel ||
    // Protection is expected but this configuration is not currently certified:
    // deny. Normal/direct browsing is not a protected path (see above).
    (!currentlyCertified() &&
      (protectionExpected(state) || protectionExpected(committedState))) ||
    // ADR-0048: the browser-level route is not (yet) verified to be the one
    // this state calls for — still the start-up block while direct browsing is
    // wanted (nothing would load anyway), or anything but the start-up block
    // while protection is expected (the DoH channel could go direct). Deny.
    !baseRoute.inPlace;
  return { cancel: blocked, proxy: state.proxy, proxyEnabled: state.proxyEnabled };
}

function getState(): ProxyManagerState {
  return state;
}

/**
 * Enqueue a durable mutation onto the single serialized owner (T5-03) and return
 * the promise for THIS mutation's turn. Every persistence path — user choices,
 * the internal enforcement flag, probe-health — routes through here so no two
 * storage writes ever interleave. The chain is kept alive across failures; the
 * returned promise still rejects so the caller can react.
 */
function enqueue<T>(job: () => Promise<T>): Promise<T> {
  const turn = mutationChain.then(job);
  mutationChain = turn.then(
    () => undefined,
    () => undefined
  );
  return turn;
}

/**
 * Durably commit a privacy-setting mutation (T5-03). SERIALIZED via enqueue():
 *
 *   1. `reduce(committedState)` computes the intended next state from the LAST
 *      ACKNOWLEDGED durable state — not from a live `state` that may hold
 *      another op's pending intention — so serialized mutations compose cleanly.
 *   2. `state` is set to that intention (routing may read it) and the write is
 *      issued. Because we are serialized, only one write is ever in flight.
 *   3. Success is acknowledged ONLY when the write did not throw AND this
 *      mutation's generation is still the newest (not superseded). On ack we
 *      promote `committedState = next`: it is now durable AND current.
 *   4. On write failure OR supersession we roll `state` back to `committedState`
 *      (the last acknowledged durable value) — NEVER to a speculative value of
 *      another operation — and reject. We never persist stale bytes and never
 *      claim a choice that was not durably written-and-current.
 *
 * Rolling back to `committedState` keeps routing conservative: a fresh profile's
 * committed state is fail-closed, and a returning proxy user's committed state
 * is their (health-unknown, blocking) proxy config — a failed write can never
 * drop either to allow-direct.
 */
function commit(reduce: (base: ProxyManagerState) => ProxyManagerState): Promise<void> {
  return enqueue(async () => {
    await initialLoad;
    const next = reduce(committedState);
    const gen = ++stateGeneration;
    state = next;
    try {
      await browser.storage.local.set({ [STORAGE_KEY]: next });
    } catch (e) {
      // Write failed: roll the runtime back to the last ACKNOWLEDGED durable
      // state (never to another op's speculative value), then surface it.
      if (stateGeneration === gen) {
        state = committedState;
        stateGeneration++;
      }
      throw e instanceof Error ? e : new Error(String(e));
    }
    // A newer mutation superseded us while the write ran (should not happen
    // under serialization, but the generation check is the durable invariant):
    // our success is stale. Roll back to the acknowledged state and refuse to
    // claim ours — do NOT promote committedState to a superseded value.
    if (stateGeneration !== gen) {
      state = committedState;
      stateGeneration++;
      throw new Error("superseded");
    }
    // Durably written AND still current: this is now the acknowledged state.
    committedState = next;
  });
}

/**
 * Best-effort durable write of a derived/internal field (probe health, the
 * enforcement flag) — T5-03. SERIALIZED through the same owner as user choices
 * so an internal write can never interleave with (and clobber) a user mutation.
 * `reduce` runs against the freshest live `state` because these fields track
 * runtime signals, not a user intention; on success we advance `committedState`
 * so the persisted record stays consistent with what a restart would load. A
 * write failure is surfaced (not swallowed) but never thrown into a timer.
 */
function persistDerived(reduce: (base: ProxyManagerState) => ProxyManagerState): Promise<void> {
  return enqueue(async () => {
    await initialLoad;
    const next = reduce(state);
    state = next;
    stateGeneration++;
    await browser.storage.local.set({ [STORAGE_KEY]: next });
    // Do not regress committedState if a later user commit already superseded
    // this derived write's generation; only advance it to keep disk == memory.
    committedState = next;
  });
}

// --- WebRTC enforcement controller (leak control 1) -------------------------
// The controller reads the CURRENT state's policy on demand, applies+verifies it
// via applyWebRtcPolicy, and records the verified/unverified result — but only
// for the latest configuration epoch (stale results discarded).
const enforcement = new WebRtcEnforcement({
  policyForCurrentState: () => {
    // Capture the configuration this verification is about. run() is serialized,
    // so this stamp belongs to the apply/report pair that follows it.
    enforcementEpoch = configEpoch;
    return webrtcPolicyFor(state);
  },
  applyPolicy: (policy) => applyWebRtcPolicy(policy),
  setControlFailed: async (failed: boolean) => {
    // --- SYNCHRONOUS half (OB6-04) — runs OUTSIDE the persistence queue ------
    // The latch and the transient runtime view move in THIS turn, before any
    // storage await, so a held unrelated write cannot delay revocation.
    if (failed) {
      // Drift, API failure, or an unsafe effective value: enforcement is NOT
      // verified. Close every protected path now.
      revokeSafety("webrtc-unverified", { webRtcUnverified: true });
    } else if (enforcementEpoch === configEpoch) {
      // A successful verification of the CURRENT configuration — the only thing
      // that may re-open the WebRTC half of the latch.
      webRtcVerifiedEpoch = configEpoch;
      if (state.webRtcControlFailed) {
        state = { ...state, webRtcControlFailed: false };
      }
    } else {
      // The configuration changed while this verification ran: it certifies a
      // configuration that is no longer current. An obsolete success never
      // certifies a new configuration.
      revokeSafety("webrtc-verification-stale", { webRtcUnverified: true });
    }

    // --- DURABLE mirror (best effort, still serialized through the one owner)
    const mirror = webRtcVerifiedEpoch !== configEpoch;
    if (committedState.webRtcControlFailed !== mirror) {
      // In-memory state already governs the gate, so a write failure here must
      // not throw (no user is awaiting this) — but it must not be silent either.
      try {
        await persistDerived((base) => ({ ...base, webRtcControlFailed: mirror }));
      } catch (e) {
        console.warn("[openbook-proxy] could not persist webRtcControlFailed:", e);
      }
    }
  }
});

async function loadState(): Promise<void> {
  // OBT4-06B: capture the generation BEFORE the async read. If a user mutation
  // (chooseNormal/setProxy/...) commits while this read is in flight, its
  // commit bumps stateGeneration; we then DISCARD this stale initial read
  // rather than clobber the newer, already-persisted choice back to
  // unset/blocked. The default in-memory state is fail-closed, so the gate is
  // never opened by discarding a load.
  const gen = stateGeneration;
  const superseded = (): boolean => stateGeneration !== gen;
  try {
    const got = await browser.storage.local.get(STORAGE_KEY);
    if (superseded()) {
      console.warn(
        "[openbook-proxy] initial load superseded by a newer committed choice; discarding stale read."
      );
      return;
    }
    const present = Object.prototype.hasOwnProperty.call(got, STORAGE_KEY);
    const parsed = parseStoredState(got[STORAGE_KEY], present);
    if (superseded()) {
      console.warn(
        "[openbook-proxy] initial load superseded by a newer committed choice; discarding stale read."
      );
      return;
    }
    state = parsed.state;
    // The loaded state IS a durably-persisted record: it becomes the acknowledged
    // rollback anchor (T5-03). A returning proxy user's committed state is thus
    // their (health-unknown, blocking) proxy config — a later failed mutation
    // rolls back to it, never to allow-direct.
    committedState = parsed.state;
    stateCorrupt = parsed.corrupt;
    // The load itself is a generation transition (it establishes the baseline);
    // bump so any read that raced it and captured the SAME gen is not treated
    // as still-current by a later comparison.
    stateGeneration++;
    if (parsed.corrupt) {
      console.warn(
        "[openbook-proxy] stored state was corrupt; failing closed and awaiting user action (never reset to direct)."
      );
    }
  } catch (e) {
    if (superseded()) {
      console.warn("[openbook-proxy] load failed but a newer choice committed; keeping it:", e);
      return;
    }
    // Storage read failed entirely: treat like a corrupt EXISTING profile —
    // fail closed, do not assume a fresh direct-browsing profile.
    console.warn("[openbook-proxy] state load failed; failing closed:", e);
    const failed = { ...DEFAULT_STATE, connectionChoice: "unset" as const };
    state = failed;
    committedState = failed;
    stateCorrupt = true;
    stateGeneration++;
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
  if (pendingConfigChanges > 0) {
    return; // a proxy change is pending: never probe a stale view (F4)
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
  const probe = classifyProbe(ok, errored);
  // OB6-04: act on a NEGATIVE result in THIS synchronous turn, before any
  // further await. A dead path must close routing immediately, never only once
  // its durable mirror reaches the front of the write queue.
  if (probe !== "ok") {
    revokeSafety("probe-failed");
  }
  // Stale-probe guard: the proxy config was replaced while this probe ran, so
  // it measured the OLD path. Discard and re-probe the CURRENT config. The
  // epoch stamp already makes this measurement worthless for the new config;
  // revoking as well keeps the transient view honest.
  if (epoch !== configEpoch) {
    revokeSafety("probe-obsolete");
    void runProbe();
    return;
  }
  // Re-verify WebRTC enforcement for the current config BEFORE certifying a
  // path that could permit proxied traffic.
  await enforcement.request();
  // Ownership recheck AFTER the enforcement await (T2-02): the configuration
  // could have changed while we probed OR while enforcement ran. A probe of
  // proxy A must NEVER certify a now-current proxy B.
  if (epoch !== configEpoch) {
    revokeSafety("probe-obsolete");
    void runProbe();
    return;
  }
  if (probe === "ok") {
    // Certify the path for THIS epoch. Routing still needs the WebRTC half of
    // the latch (currentlyCertified()), which `enforcement.request()` above has
    // just settled for this same epoch.
    pathProvenEpoch = epoch;
  }
  // Health is a derived, self-healing value (re-probed every interval): persist
  // it through the SERIALIZED durable owner (T5-03) so it never interleaves with
  // a user choice, and never throw into the timer (unhandled rejection) — the
  // gate is governed by the in-memory latch regardless. Surface it, don't
  // swallow it.
  try {
    await persistDerived((base) => {
      const next = nextHealthState(base, probe);
      return {
        ...base,
        // Re-check the captured epoch AT EXECUTION TIME (OB6-04): this reducer
        // runs when the queued write actually reaches the front of the owner,
        // which may be long after the probe. Never record "healthy" for a
        // configuration the latch is refusing to certify — a delayed write must
        // not certify a configuration that changed while it waited.
        health: next.health === "healthy" && !currentlyCertified() ? "unknown" : next.health,
        consecutiveFailures: next.consecutiveFailures
      };
    });
  } catch (e) {
    console.warn("[openbook-proxy] could not persist probe health:", e);
  }
}

function startProbeLoop(): void {
  if (probeTimer) clearInterval(probeTimer);
  probeTimer = setInterval(() => {
    // Re-verify the browser-level route too (ADR-0048): a proxy typed into
    // Settings mid-session changes it without telling this extension.
    void baseRoute.sync();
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
// Answered from routingDecision() — the SAME value proxy.onRequest is given for
// this request (OB6-03), so the two registered callbacks cannot disagree.
function onBeforeRequest(
  details: browser.webRequest._OnBeforeRequestDetails
): browser.webRequest.BlockingResponse {
  if (isProbeRequest({ url: details.url, tabId: details.tabId }, activeProbeUrl)) {
    return { cancel: false };
  }
  const cancel = routingDecision().cancel;
  // ADR-0048: remember top-level pages refused while this session is still
  // starting up, so a profile that turns out to have chosen normal browsing
  // gets them loaded once the route is open (see reloadPagesBlockedAtStartup).
  // Bounded, in memory only, and dropped as soon as start-up settles.
  if (
    cancel &&
    !startupSettled &&
    details.type === "main_frame" &&
    details.tabId >= 0 &&
    (startupRefused.has(details.tabId) || startupRefused.size < STARTUP_REFUSED_MAX)
  ) {
    startupRefused.set(details.tabId, details.url);
  }
  return { cancel };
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
function baseResponse(): {
  state: ProxyManagerState;
  mode: ReturnType<typeof connectionMode>;
  corrupt: boolean;
  /** False while the browser-level route is not the one this state calls for
   * (ADR-0048); everything is denied until it is. */
  routeInPlace: boolean;
} {
  return {
    state,
    mode: connectionMode(state, stateCorrupt),
    corrupt: stateCorrupt,
    routeInPlace: baseRoute.inPlace
  };
}
function okResponse(): { ok: true } & ReturnType<typeof baseResponse> {
  return { ok: true, ...baseResponse() };
}
function errResponse(error: string): { ok: false; error: string } & ReturnType<typeof baseResponse> {
  return { ok: false, error, ...baseResponse() };
}
/** Map a commit()/persist() failure to a stable, user-facing error code. A lost
 * race (a newer choice superseded this one) is reported distinctly so the UI
 * can simply re-read state; a real write failure asks the user to retry. */
function persistError(e: unknown): string {
  const msg = e instanceof Error ? e.message : String(e);
  return msg === "superseded" ? "superseded" : "storage-write-failed";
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
      pendingConfigChanges++;
      if (activeProbeController) activeProbeController.abort();
      const proxy = msg.proxy;
      const proxyEnabled = msg.proxyEnabled;
      // ADR-0048: put the start-up block back BEFORE the new intention exists,
      // so leaving direct browsing never has a moment where a proxy is expected
      // and the browser-level route is still open.
      await baseRoute.close();
      try {
        // Reducer runs against the last ACKNOWLEDGED durable state (T5-03), so a
        // proxy write started while another mutation is pending composes on the
        // committed baseline, not on a speculative value.
        await commit((base) => ({
          ...base,
          proxy,
          proxyEnabled,
          // Configuring a proxy is the explicit "proxy" connection choice.
          connectionChoice: proxy !== null && proxyEnabled ? "proxy" : base.connectionChoice,
          // Reset health on reconfiguration: must re-prove the path. Until the
          // next successful probe, fail-closed treats it as not-yet-safe.
          health: "unknown",
          consecutiveFailures: 0,
          // Entering/altering a protected config: enforcement is unverified until
          // a fresh apply confirms it (pending transitions block in protected mode).
          webRtcControlFailed: true
        }));
      } catch (e) {
        // Not durably saved: report failure so the caller does not believe the
        // proxy is configured. In-memory state was rolled back by commit().
        await baseRoute.sync();
        return errResponse(persistError(e));
      } finally {
        pendingConfigChanges--;
      }
      stateCorrupt = false;
      // Settle the base route for the state that was actually written (a
      // cleared proxy in normal mode goes back to direct; anything else keeps
      // the block). Unverified => routing stays denied; say so.
      const routeOk = await baseRoute.sync();
      await enforcement.request();
      void runProbe();
      return routeOk ? okResponse() : errResponse("base-route-unverified");
    }
    case "setKillSwitch": {
      const killSwitch = msg.killSwitch;
      // Turning the kill switch ON expects protection: close the browser-level
      // route first (ADR-0048). Turning it off re-opens it only after the
      // durable write, below.
      if (killSwitch) await baseRoute.close();
      try {
        await commit((base) => ({ ...base, killSwitch }));
      } catch (e) {
        await baseRoute.sync();
        return errResponse(persistError(e));
      }
      const routeOk = await baseRoute.sync();
      await enforcement.request();
      return routeOk ? okResponse() : errResponse("base-route-unverified");
    }
    case "chooseNormal": {
      // Explicit first-run choice: normal/direct browsing with hardening. This
      // is a deliberate user decision (distinct from an invalid-config
      // fallback), so the kill switch is turned off and the choice recorded.
      // Transactional: acknowledge success ONLY after the choice is durably
      // written AND still current (OBT4-06). On a write failure we return
      // ok:false so the welcome page stays visible with a retry — a fresh user
      // who "chose normal" but whose choice was NOT saved must not be told it
      // succeeded (a restart would forget it and fail closed).
      const firstChoice = committedState.connectionChoice === "unset" && !stateCorrupt;
      try {
        // Reducer against the acknowledged durable baseline (T5-03): if a proxy
        // write is pending/failed concurrently, the normal choice is only
        // acknowledged after ITS OWN durable write, and a failure rolls back to
        // committedState (fail-closed for a fresh user) — never to the other
        // op's speculative value.
        await commit((base) => ({
          ...base,
          connectionChoice: "normal",
          proxyEnabled: false,
          proxy: null,
          killSwitch: false,
          health: "unknown",
          consecutiveFailures: 0
        }));
      } catch (e) {
        return errResponse(persistError(e));
      }
      stateCorrupt = false;
      // ADR-0048: only NOW — after the choice is durable — lift the browser's
      // start-up block. If it cannot be lifted (or the lift cannot be read
      // back) the browser stays blocked and the welcome page is told, so it
      // stays open with the error instead of closing on a browser that cannot
      // load anything.
      const routeOk = await baseRoute.sync();
      await enforcement.request();
      // First choice on this profile: no web page can have loaded yet, so any
      // web tab is one that failed against the start-up block. Load it now.
      if (routeOk && firstChoice && !routingDecision().cancel) void reloadPagesBlockedAtStartup();
      return routeOk ? okResponse() : errResponse("direct-route-unavailable");
    }
    case "probeNow":
      await baseRoute.sync();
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

// Both callbacks are handed the SAME decision function (OB6-03): the proxy
// handler no longer reads the raw live state and no longer makes its own call.
installProxyHandler(routingDecision, (details) => isProbeRequest(details, activeProbeUrl));
installFailClosed();
installDriftListener();

// First-run welcome (T2-04): on fresh install, open the local welcome surface so
// the user makes the explicit Start Browsing / Configure Proxy choice. Guarded
// and feature-detected; failure here never affects the fail-closed gate.
let welcomeOpened = false;
/** Open the welcome page at most once per session. Never affects the gate. */
function openWelcomeOnce(): void {
  if (welcomeOpened) return;
  welcomeOpened = true;
  try {
    void browser.tabs?.create?.({ url: browser.runtime.getURL("welcome.html") });
  } catch (e) {
    console.warn("[openbook-proxy] could not open welcome page:", e);
  }
}
function installWelcomeOnFirstRun(): void {
  try {
    browser.runtime.onInstalled?.addListener?.((details: { reason?: string }) => {
      if (details && details.reason === "install") openWelcomeOnce();
    });
  } catch (e) {
    console.warn("[openbook-proxy] onInstalled unavailable:", e);
  }
}
installWelcomeOnFirstRun();

/** True once start-up has settled; nothing is remembered for replay after it. */
let startupSettled = false;
/** tabId -> URL of top-level pages this extension refused during start-up. */
const startupRefused = new Map<number, string>();
const STARTUP_REFUSED_MAX = 64;

/**
 * Load again the pages that were requested before the start-up block was lifted
 * (ADR-0048). Runs once, right after the first lift of a session in normal
 * mode, when no web page can have loaded yet. Two kinds of casualty:
 *   * pages THIS extension refused (cancelled in onBeforeRequest): the tab is
 *     left blank, so the URL is taken from `startupRefused`;
 *   * pages requested before this extension's listener existed: they hit the
 *     browser-level block and show a proxy error, so the tab still carries its
 *     URL and is simply reloaded.
 * Best effort: it never affects the gate, and every load it starts goes through
 * the same routing decision as any other request.
 */
async function reloadPagesBlockedAtStartup(): Promise<void> {
  const refused = new Map(startupRefused);
  startupRefused.clear();
  for (const [tabId, url] of refused) {
    try {
      await browser.tabs.update(tabId, { url });
    } catch (e) {
      console.warn("[openbook-proxy] could not load a page refused at start-up:", e);
    }
  }
  try {
    const tabs = (await browser.tabs?.query?.({})) ?? [];
    for (const tab of tabs) {
      if (tab.id === undefined || tab.discarded || refused.has(tab.id)) continue;
      if (typeof tab.url !== "string" || !/^https?:/i.test(tab.url)) continue;
      try {
        await browser.tabs.reload(tab.id);
      } catch (e) {
        console.warn("[openbook-proxy] could not reload a tab blocked at start-up:", e);
      }
    }
  } catch (e) {
    console.warn("[openbook-proxy] could not list tabs to reload after start-up:", e);
  }
}

async function init(): Promise<void> {
  initialLoad = loadState();
  await initialLoad;
  initialized = true;
  // ADR-0048: the browser came up with its start-up block in place. Now that
  // the stored state is known, either keep/verify that block (anything that
  // expects protection, or no choice yet) or lift it (a durable, explicit
  // normal choice). Until this resolves, routingDecision() denies everything.
  await baseRoute.sync();
  // ADR-0048: with no choice made the browser is offline by design, on every
  // start — not only the first. Show the page where the choice is made, so a
  // user who closed it last time is not left with a browser that loads nothing
  // and no explanation.
  if (state.connectionChoice === "unset" && !stateCorrupt) openWelcomeOnce();
  // A profile that chose normal browsing starts blocked like every other and
  // was only just opened: pages asked for before this point (a link handed over
  // by another application, restored tabs) hit the start-up block and show a
  // proxy error. Load them again now that the route is open.
  startupSettled = true;
  if (baseRoute.verified === "direct" && !routingDecision().cancel) {
    void reloadPagesBlockedAtStartup();
  } else {
    startupRefused.clear();
  }
  // Verify WebRTC enforcement for the loaded state before proving the path.
  await enforcement.request();
  // Prove the path NOW rather than trusting persisted health. Until this
  // resolves, health is "unknown" and fail-closed blocks — so there is no
  // window where stale "healthy" permits traffic.
  await runProbe();
  startProbeLoop();
}

void init();

// Test-only accessors (never imported by the extension runtime). `getGeneration`
// and `isInitialized` let the race tests observe the OBT4-06B ordering; loadState
// is exported so a test can drive the stale-read-vs-committed-choice scenario;
// `getCommittedState` and `wouldCancel` let the T5-03 tests observe the
// acknowledged rollback anchor and the ACTUAL conservative routing decision (the
// same one onBeforeRequest applies) rather than only the live intention.
export { handleMessage, getState, enforcement, loadState };
export function getGeneration(): number { return stateGeneration; }
export function isInitialized(): boolean { return initialized; }
export function getCommittedState(): ProxyManagerState { return committedState; }
export function wouldCancel(): boolean { return routingDecision().cancel; }
/** Test-only: why the synchronous safety latch is currently closed. */
export function safetyDenyReason(): string { return currentlyCertified() ? "" : safetyReason; }
/** Test-only: the browser-level route last verified (ADR-0048), or null. */
export function verifiedBaseRoute(): string | null { return baseRoute.verified; }
