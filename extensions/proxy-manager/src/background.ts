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
  policyForCurrentState: () => webrtcPolicyFor(state),
  applyPolicy: (policy) => applyWebRtcPolicy(policy),
  setControlFailed: async (failed: boolean) => {
    if (state.webRtcControlFailed !== failed) {
      // Serialized through the durable-mutation owner (T5-03) so this internal
      // enforcement flag never interleaves with a user choice. In-memory state
      // already governs the gate, so a write failure here must not throw (no
      // user is awaiting this) — but it must not be silent either.
      try {
        await persistDerived((base) => ({ ...base, webRtcControlFailed: failed }));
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
  // Health is a derived, self-healing value (re-probed every interval): persist
  // it through the SERIALIZED durable owner (T5-03) so it never interleaves with
  // a user choice, and never throw into the timer (unhandled rejection) — the
  // gate is governed by in-memory state regardless. Surface it, don't swallow it.
  try {
    await persistDerived((base) => {
      const next = nextHealthState(base, probe);
      return { ...base, health: next.health, consecutiveFailures: next.consecutiveFailures };
    });
  } catch (e) {
    console.warn("[openbook-proxy] could not persist probe health:", e);
  }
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

/**
 * Conservative fail-closed gate (T5-03). A request is ALLOWED only when BOTH the
 * live intention (`state`) AND the last ACKNOWLEDGED durable state
 * (`committedState`) agree it is allowed; if either would block, we block.
 * Consequences:
 *   - While a gate-OPENING choice (e.g. an explicit "normal") is PENDING or has
 *     FAILED, committedState is still fail-closed, so routing stays fail-closed —
 *     it never allow-directs on an unwritten intention.
 *   - A gate-opening choice takes effect only once it is durably committed (then
 *     both agree). This is the ONLY path a fresh user reaches direct.
 *   - A returning proxy user reconfiguring stays blocked (both proxy configs are
 *     health-unknown) until re-proven — never dropped to direct by a pending or
 *     failed write.
 */
function shouldCancel(): boolean {
  return decideRequest(state).cancel || decideRequest(committedState).cancel;
}

// --- Fail-closed blocking listener (leak control 4) -------------------------
function onBeforeRequest(
  details: browser.webRequest._OnBeforeRequestDetails
): browser.webRequest.BlockingResponse {
  if (isProbeRequest({ url: details.url, tabId: details.tabId }, activeProbeUrl)) {
    return { cancel: false };
  }
  return { cancel: shouldCancel() };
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
      if (activeProbeController) activeProbeController.abort();
      const proxy = msg.proxy;
      const proxyEnabled = msg.proxyEnabled;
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
        return errResponse(persistError(e));
      }
      stateCorrupt = false;
      await enforcement.request();
      void runProbe();
      return okResponse();
    }
    case "setKillSwitch": {
      const killSwitch = msg.killSwitch;
      try {
        await commit((base) => ({ ...base, killSwitch }));
      } catch (e) {
        return errResponse(persistError(e));
      }
      await enforcement.request();
      return okResponse();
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
      await enforcement.request();
      return okResponse();
    }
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
  initialized = true;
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
export function wouldCancel(): boolean { return shouldCancel(); }
