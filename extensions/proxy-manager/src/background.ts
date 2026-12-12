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
//   5. BASE ROUTE (ADR-0058) — the browser starts every launch with all traffic
//      pointed at a dead loopback proxy (AutoConfig). baseroute.ts lifts that
//      block, through browser.proxy.settings, ONLY while the routing decision
//      below authorizes the direct route, and keeps or re-asserts it in every
//      other state. Routing is denied whenever the route read back from the
//      browser is not the one the decision calls for.
//
// Persisted state is validated + migrated by statestore.parseStoredState — a
// missing state is a fresh profile (fail-closed), a corrupt state blocks (never
// silently reset to direct), and an invalid saved proxy forces the kill switch.

import {
  type ProxyManagerState,
  type ProxyConfig,
  type ProbeResult,
  type DisplayStatus,
  DEFAULT_STATE
} from "./types.js";
import {
  decideRequest,
  displayStatus,
  isProbeRequest,
  nextHealthState,
  rejectProxyConfig
} from "./failclosed.js";
import { parseStoredState, connectionMode, unloadableReason } from "./statestore.js";
import { WebRtcEnforcement } from "./enforcement.js";
import { installProxyHandler, type RoutingView } from "./proxy.js";
import { BaseRouteController, type BaseRoute, type ProxySettingsApi } from "./baseroute.js";
import {
  applyWebRtcPolicy,
  webrtcPolicyFor,
  stricterWebRtcPolicy,
  type WebRtcPolicy,
  type WebRtcApplyDiag
} from "./leakcontrols.js";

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
 * True when the initial read of the stored state FAILED (as opposed to the key
 * being absent). The in-memory state is then the fail-closed default, NOT the
 * user's saved configuration, so a blind read-modify-write on it (e.g. a lone
 * kill-switch toggle) would destroy the stored config. Such reducers refuse.
 */
let loadFailed = false;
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
 * probe must not run while this is non-zero: setProxy revokes the live
 * identity synchronously, but its commit may be queued behind another slow write,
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
 * Probe sequence (P2). Each probe that actually measures the path takes the next
 * number when it starts. A probe's result may CERTIFY or be recorded only while
 * no newer probe has started: two probes can overlap (the first is past its
 * fetch, waiting on enforcement, when the second starts), and an older OK
 * resuming after a newer FAIL must never re-open a path the newer measurement
 * just closed. A negative result still revokes at once (revocation is always
 * safe), whichever probe it came from.
 */
let probeSeq = 0;
// --- Certification identity (A2 / N02) --------------------------------------
// A probe or an enforcement verification certifies one EXACT thing, not "whatever
// is current when an epoch counter happens to match":
//
//   ROUTE IDENTITY  routeKey(state)   endpoint (type, host, port, proxyDNS,
//                                     username) + the health-check URL the proof
//                                     was measured with. "none" when no proxy is
//                                     engaged.
//   POLICY IDENTITY policyKey(policy) the WebRTC policy whose EFFECTIVE value was
//                                     read back as applied.
//
// The previous design used an epoch that was incremented when a change was merely
// REQUESTED. A probe that began after the request but while the old config was
// still installed therefore carried the NEW epoch, and certified whichever config
// was installed when the epoch next matched (a successful probe of A certified
// queued B; a probe aimed at a pending B certified the restored A after B's write
// failed). Keys are compared against the config that is installed when the
// result is applied and again when it is persisted, so a result for any other
// configuration is simply discarded.
//
// Revocation (drop a proof now, synchronously) and installation (a different
// config becoming the committed one) are separate events: a request to change the
// config revokes nothing by itself, because the installed config's proof is still
// true; installing B makes A's proof irrelevant because B's key differs.

/** Identity of the route a state engages; "none" when no proxy is engaged. */
function routeKey(s: ProxyManagerState): string {
  if (!s.proxyEnabled || s.proxy === null) return "none";
  const p = s.proxy;
  return JSON.stringify([p.type, p.host, p.port, p.proxyDNS, p.username ?? null, p.checkUrl ?? null]);
}

/** Identity of a WebRTC policy (the effective-control condition certified). */
function policyKey(p: WebRtcPolicy): string {
  return `${p.peerConnectionEnabled ? "pc-on" : "pc-off"}/${p.webRTCIPHandlingPolicy}`;
}

/** The policy the effective controls must hold NOW: the stricter of the live
 * (possibly pending) state and the acknowledged state. */
function requiredPolicy(): WebRtcPolicy {
  return stricterWebRtcPolicy(webrtcPolicyFor(state), webrtcPolicyFor(committedState));
}

// --- Transient safety certification (OB6-04) --------------------------------
// THREE things are deliberately kept apart:
//
//   1. DURABLE INTENT       — `state` / `committedState`, written through the
//                             single serialized `mutationChain` owner. Unchanged.
//   2. TRANSIENT HEALTH     — the two identity stamps below. They are runtime
//                             signals, not user intentions, and they live
//                             OUTSIDE the persistence queue.
//   3. SYNCHRONOUS SAFETY   — `revokeSafety()` closes every protected routing
//      DENY LATCH             path in the SAME synchronous turn as the event
//                             that caused it, before any storage await.

/** Policy identity whose WebRTC enforcement was VERIFIED applied. null => none. */
let webRtcVerifiedKey: string | null = null;
/** Route identity a probe PROVED healthy. null => none. */
let pathProvenKey: string | null = null;
/** Why the latch is currently closed (diagnostics only). */
let safetyReason = "startup";
/**
 * Policy identity the enforcement controller last read to apply. run() is
 * serialized, so this is the policy THIS verification is about; it is compared
 * with the policy required when the verification reports back, so a verification
 * that raced a configuration change certifies nothing.
 */
let enforcementKey: string | null = null;

/** True when `s`'s route (if any) is the one a probe proved. */
function pathCertifiedFor(s: ProxyManagerState): boolean {
  const k = routeKey(s);
  return k === "none" || pathProvenKey === k;
}

/**
 * True when the CURRENT configuration is fully certified: the path was proven
 * for the installed route (and the live route) AND the effective WebRTC value
 * was verified for the policy required right now.
 */
function currentlyCertified(): boolean {
  return (
    pathCertifiedFor(state) &&
    pathCertifiedFor(committedState) &&
    webRtcVerifiedKey !== null &&
    webRtcVerifiedKey === policyKey(requiredPolicy())
  );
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
 * IMMEDIATE, SYNCHRONOUS safety revocation (OB6-04). Deliberately NOT routed
 * through `mutationChain`: it completes before any storage await, so a queued
 * unrelated write can never delay it.
 *
 * It (a) drops the identity stamps, closing every protected routing path via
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
  pathProvenKey = null;
  if (opts.webRtcUnverified) webRtcVerifiedKey = null;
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
 * A request is allowed only when ALL THREE agree:
 *   1. the live intention (`state`) allows it,
 *   2. the last ACKNOWLEDGED durable state (`committedState`) allows it, and
 *   3. the synchronous safety latch is open for the current configuration.
 *
 * Which ROUTE is authorized is part of the decision: two states that both allow
 * traffic but to different destinations (proxy A vs direct) are different
 * authorizations and are never conflated.
 *
 * (1)+(2) keep a gate-OPENING change from routing direct before its durable
 * acknowledgement: while an explicit "normal" is pending or has failed,
 * committedState is still fail-closed, so BOTH callbacks stay closed and the
 * pending window carries no direct route at all. (3) closes the protected paths
 * the instant a safety event is observed, without waiting for storage.
 *
 * This is the STATE half of the decision. routingDecision() below adds the
 * fourth condition (ADR-0058): the browser-level route must be the one this
 * decision calls for.
 */
function stateRoutingDecision(): RoutingView {
  const blocked =
    decideRequest(state).cancel ||
    decideRequest(committedState).cancel ||
    // Protection is expected but this configuration is not currently certified:
    // deny. Normal/direct browsing is not a protected path (see above).
    (!currentlyCertified() &&
      (protectionExpected(state) || protectionExpected(committedState)));
  // ROUTE AUTHORIZATION (A2 / N01): when traffic is allowed the route is the
  // ACKNOWLEDGED one. A pending transition that RELAXES protection (healthy
  // proxy A -> normal) therefore keeps routing through A (or blocks) until its
  // durable write is acknowledged; the live `state` never selects the
  // destination. When both agree this is the same value as before.
  return { cancel: blocked, proxy: committedState.proxy, proxyEnabled: committedState.proxyEnabled };
}

/**
 * The browser-level route the state decision calls for (ADR-0058).
 *
 * "direct" ONLY when the state decision above authorizes the direct route: the
 * saved state was read (not the fail-closed defaults held before the load, not
 * a stand-in for an unreadable or corrupt record), and both the live intention
 * and the acknowledged state allow traffic with no proxy engaged. That is the
 * same authorization proxy.onRequest answers {type:"direct"} from, so the
 * start-up block is lifted by exactly the states that are allowed to browse
 * direct and by nothing else. Everything else, including every proxy state,
 * keeps the start-up block: in proxy mode proxy.onRequest routes each request
 * to the user's proxy on top of it, and what this extension is never asked
 * about (the DNS-over-HTTPS channel) dies on loopback instead of going direct.
 */
function wantedBaseRoute(): BaseRoute {
  if (!initialized || loadFailed || stateCorrupt) return "blocked";
  const r = stateRoutingDecision();
  return !r.cancel && (!r.proxyEnabled || r.proxy === null) ? "direct" : "blocked";
}

/**
 * Serialized owner of the browser-level route. `inPlace` is true only when the
 * route last READ BACK from the browser is the one wantedBaseRoute() names now.
 */
const baseRoute = new BaseRouteController(
  () => (browser.proxy as unknown as { settings?: ProxySettingsApi } | undefined)?.settings,
  wantedBaseRoute
);

/**
 * The decision both registered callbacks are answered from: the state decision,
 * AND the browser-level route verified to be the one it calls for (ADR-0058).
 * While the route is unverified, mid-change or not the wanted one, everything
 * is denied: still the start-up block while direct browsing is authorized
 * (nothing would load anyway, and a proxy error would be shown as if the site
 * failed), or anything but the start-up block while protection is expected (the
 * DoH channel could connect direct).
 */
function routingDecision(): RoutingView {
  const r = stateRoutingDecision();
  return baseRoute.inPlace ? r : { ...r, cancel: true };
}

/** What the route authorization currently is, for display and tests. */
export type AuthorizedRoute =
  | { kind: "blocked" }
  | { kind: "direct" }
  | { kind: "proxy"; endpoint: string };
function authorizedRoute(): AuthorizedRoute {
  const r = routingDecision();
  if (r.cancel) return { kind: "blocked" };
  if (!r.proxyEnabled || r.proxy === null) return { kind: "direct" };
  return { kind: "proxy", endpoint: `${r.proxy.type}://${r.proxy.host}:${r.proxy.port}` };
}
/** True while a live intention has not been acknowledged (a durable write is in flight or failed-and-rolling-back). */
function transitionPending(): boolean {
  return routeKey(state) !== routeKey(committedState) ||
    state.connectionChoice !== committedState.connectionChoice ||
    state.killSwitch !== committedState.killSwitch ||
    state.proxyEnabled !== committedState.proxyEnabled;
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
 * A transition failed or was superseded and the runtime was restored to the
 * acknowledged state (A2 / N01). WebRTC is externally applied state, so
 * restoring the JS object is not enough: any verification taken while the
 * speculative state was live is obsolete (it was a verification of the policy
 * required THEN). Drop it synchronously, mark enforcement unverified, and run a
 * fresh apply + readback for the restored state; the route latch stays closed
 * for protected paths until that readback matches. The PATH proof is kept: it is
 * keyed to an installed route this failed write never changed.
 */
function rollbackRevoke(reason: string): void {
  safetyReason = reason;
  webRtcVerifiedKey = null;
  if (!state.webRtcControlFailed) state = { ...state, webRtcControlFailed: true };
  void enforcement.request().then(() => runProbe());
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
    // Validate with the LOADER's own rules BEFORE touching live state or
    // storage: a state a restart would reject or reinterpret is never written
    // (it would silently destroy the user's choice or change its protection).
    const unloadable = unloadableReason(next);
    if (unloadable !== null) {
      throw new Error(`invalid-state:${unloadable}`);
    }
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
      rollbackRevoke("write-failed");
      throw e instanceof Error ? e : new Error(String(e));
    }
    // A newer mutation superseded us while the write ran (should not happen
    // under serialization, but the generation check is the durable invariant):
    // our success is stale. Roll back to the acknowledged state and refuse to
    // claim ours — do NOT promote committedState to a superseded value.
    if (stateGeneration !== gen) {
      state = committedState;
      stateGeneration++;
      rollbackRevoke("superseded");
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
    const unloadable = unloadableReason(next);
    if (unloadable !== null) {
      throw new Error(`invalid-state:${unloadable}`);
    }
    state = next;
    const gen = ++stateGeneration;
    if (stateCorrupt || loadFailed) {
      // The in-memory state is a fail-closed stand-in, NOT the user's record. A
      // derived (health / enforcement-flag) write would replace whatever the
      // stored record still holds - possibly recoverable endpoint fields - with
      // that stand-in before the user has chosen anything. Keep it in memory
      // only; the next explicit user choice writes a coherent record.
      committedState = next;
      return;
    }
    try {
      await browser.storage.local.set({ [STORAGE_KEY]: next });
    } catch (e) {
      // The derived value was not made durable. Do not keep REPORTING it: roll
      // the health fields back to the acknowledged record so the displayed
      // health matches what routing (which also requires the acknowledged
      // state to allow) actually does.
      if (stateGeneration === gen) {
        state = {
          ...state,
          health: committedState.health,
          consecutiveFailures: committedState.consecutiveFailures
        };
      }
      throw e;
    }
    // Do not regress committedState if a later user commit already superseded
    // this derived write's generation; only advance it to keep disk == memory.
    committedState = next;
  });
}

// --- WebRTC enforcement controller (leak control 1) -------------------------
// The controller reads the CURRENT state's policy on demand, applies+verifies it
// via applyWebRtcPolicy, and records the verified/unverified result — but only
// for the policy required now (stale results discarded).
/** Last enforcement apply diagnostic + counters, exposed via getState `debug`. */
let lastApplyDiag: WebRtcApplyDiag | null = null;
let applyCount = 0;
let verifiedCount = 0;
let staleCount = 0;
let lastControlFailedCall: { failed: boolean; verdict: string } | null = null;
/** Durable webRtcControlFailed mirror writes queued/in flight. */
let mirrorsQueued = 0;

const enforcement = new WebRtcEnforcement({
  // PURE: the STRICTER of the live (possibly pending) state and the acknowledged
  // state - a gate-opening choice whose write has not been acknowledged (or
  // later fails) must never relax WebRTC and then be certified. onDrift also
  // calls this, so it must have no side effects.
  policyForCurrentState: () => requiredPolicy(),
  applyPolicy: (policy) => {
    // Capture the configuration this verification is about, where the apply
    // happens. run() is serialized and calls policyForCurrentState() and this
    // back to back with no await between, so the stamp belongs to the
    // apply/report pair that follows.
    enforcementKey = policyKey(policy);
    applyCount++;
    return applyWebRtcPolicy(policy, (d) => {
      lastApplyDiag = d;
    });
  },
  setControlFailed: async (failed: boolean) => {
    // --- SYNCHRONOUS half (OB6-04) — runs OUTSIDE the persistence queue ------
    // The latch and the transient runtime view move in THIS turn, before any
    // storage await, so a held unrelated write cannot delay revocation.
    if (failed) {
      // Drift, API failure, or an unsafe effective value: enforcement is NOT
      // verified. Close every protected path now.
      lastControlFailedCall = { failed, verdict: "unverified" };
      revokeSafety("webrtc-unverified", { webRtcUnverified: true });
    } else if (enforcementKey === policyKey(requiredPolicy())) {
      // A successful verification of the policy REQUIRED NOW — the only thing
      // that may re-open the WebRTC half of the latch.
      webRtcVerifiedKey = enforcementKey;
      verifiedCount++;
      lastControlFailedCall = { failed, verdict: "verified" };
      if (state.webRtcControlFailed) {
        state = { ...state, webRtcControlFailed: false };
      }
    } else {
      // The configuration changed while this verification ran: it certifies a
      // configuration that is no longer current. An obsolete success never
      // certifies a new configuration.
      staleCount++;
      lastControlFailedCall = { failed, verdict: "stale" };
      revokeSafety("webrtc-verification-stale", { webRtcUnverified: true });
    }

    // --- DURABLE mirror (best effort, still serialized through the one owner)
    // The controller no longer serializes applies behind this write (P1), so two
    // mirror writes can be queued at once. The value is therefore computed when
    // the write RUNS (the freshest truth), and a write is skipped only when none
    // is queued and the acknowledged record already agrees.
    const mirrorNow = (): boolean => webRtcVerifiedKey !== policyKey(requiredPolicy());
    if (mirrorsQueued > 0 || committedState.webRtcControlFailed !== mirrorNow()) {
      mirrorsQueued++;
      // In-memory state already governs the gate, so a write failure here must
      // not throw (no user is awaiting this) — but it must not be silent either.
      try {
        await persistDerived((base) => ({ ...base, webRtcControlFailed: mirrorNow() }));
      } catch (e) {
        console.warn("[openbook-proxy] could not persist webRtcControlFailed:", e);
      } finally {
        mirrorsQueued--;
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
    loadFailed = true;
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
  // A probe measures the INSTALLED configuration only. While a different config
  // is pending (live state != acknowledged state) a probe would measure
  // something no result may be attributed to; the post-commit / post-rollback
  // re-probe covers whichever config ends up installed.
  const identity = routeKey(committedState);
  if (routeKey(state) !== identity || identity === "none") {
    return;
  }
  if (pendingConfigChanges > 0) {
    return; // a proxy change is pending: never probe a stale view (review F4)
  }
  const checkUrl = state.proxy.checkUrl;
  if (!checkUrl) {
    return; // unprovable -> stays blocked; surfaced in the popup
  }
  if (activeProbeUrl !== null) {
    return; // one probe at a time; the nonce exemption is single-use
  }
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
  const seq = ++probeSeq;
  const newerProbeStarted = (): boolean => seq !== probeSeq;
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
  // The probe's identity must still be the installed one whenever its result is
  // APPLIED (here, after enforcement) and when it is PERSISTED (the reducer
  // below). A result for any other configuration is discarded, never attributed.
  const stillInstalled = (): boolean =>
    routeKey(state) === identity && routeKey(committedState) === identity;
  // OB6-04: act on a NEGATIVE result in THIS synchronous turn, before any
  // further await — but only for the configuration it measured: a dead path of A
  // says nothing about a pending B, and must not revoke B's (future) proof.
  if (probe !== "ok" && stillInstalled()) {
    revokeSafety("probe-failed");
  }
  if (!stillInstalled()) {
    revokeSafety("probe-obsolete");
    void runProbe();
    return;
  }
  // Re-verify WebRTC enforcement for the current config BEFORE certifying a
  // path that could permit proxied traffic.
  await enforcement.request();
  // P2: a newer probe may have started (and failed) while enforcement ran: this
  // older result must not re-certify what the newer measurement revoked. (Only
  // one probe can be in its fetch at a time, so a newer probe can start only
  // after this one's fetch ended, i.e. during THIS await.)
  if (newerProbeStarted()) {
    return;
  }
  // Ownership recheck AFTER the enforcement await (T2-02): the installed
  // configuration could have changed while we probed OR while enforcement ran. A
  // probe of proxy A must NEVER certify a now-current proxy B.
  if (!stillInstalled()) {
    revokeSafety("probe-obsolete");
    void runProbe();
    return;
  }
  if (probe === "ok") {
    // Certify exactly the route that was measured. Routing still needs the
    // WebRTC half of the latch (currentlyCertified()), which
    // `enforcement.request()` above has just settled for the required policy.
    pathProvenKey = identity;
  }
  // Health is a derived, self-healing value (re-probed every interval): persist
  // it through the SERIALIZED durable owner (T5-03) so it never interleaves with
  // a user choice, and never throw into the timer (unhandled rejection) — the
  // gate is governed by the in-memory latch regardless. Surface it, don't
  // swallow it.
  try {
    await persistDerived((base) => {
      // Re-check the identity AT EXECUTION TIME (OB6-04 / A2 N02): this reducer
      // runs when the queued write actually reaches the front of the owner,
      // which may be long after the probe. A result measured on another
      // configuration is never recorded against this one.
      if (routeKey(base) !== identity || routeKey(committedState) !== identity) return base;
      const next = nextHealthState(base, probe);
      return {
        ...base,
        // Never record "healthy" for a configuration the latch is refusing to
        // certify — a delayed write must not certify what changed while it waited.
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
    // Re-verify the browser-level route too (ADR-0058): a proxy typed into
    // Settings or about:config mid-session changes it without telling us.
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

// ADR-0058 start-up replay (see reloadPagesBlockedAtStartup below).
/** True once start-up has settled; nothing is remembered for replay after it. */
let startupSettled = false;
/** tabId -> URL of top-level pages this extension refused during start-up. */
const startupRefused = new Map<number, string>();
const STARTUP_REFUSED_MAX = 64;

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
  // ADR-0058: remember top-level pages refused while this session is still
  // starting up, so a profile that turns out to have chosen normal browsing
  // gets them loaded once the route is open (reloadPagesBlockedAtStartup).
  // Bounded, in memory only, and dropped as soon as start-up settles.
  if (
    cancel &&
    !startupSettled &&
    (details as { type?: string }).type === "main_frame" &&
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
  | { cmd: "chooseNormal" } // explicit normal/direct browsing (first run, or leaving a proxy)
  | { cmd: "probeNow" };

/**
 * What the user is told. Derived from routingDecision() — the SAME value the
 * two request callbacks are answered from — never from decideRequest(state)
 * alone, which can disagree with the real route (a pending or unacknowledged
 * state, a closed safety latch, a probe-health write that did not land).
 */
function effectiveStatus(): DisplayStatus {
  // The defaults held before the initial load finished are NOT the user's saved
  // configuration: never present them as loaded state.
  if (!initialized) return "pending";
  if (loadFailed) return "unavailable";
  if (stateCorrupt) return "corrupt";
  if (routingDecision().cancel) {
    if (transitionPending()) return "pending";
    const c = committedState;
    if (c.connectionChoice === "proxy" && !c.proxyEnabled && c.proxy !== null) return "paused";
    // Proxy path proven for the installed route, but the effective WebRTC value
    // is not verified for the required policy: protected-UNVERIFIED, blocked.
    if (
      routeKey(c) !== "none" &&
      pathProvenKey === routeKey(c) &&
      webRtcVerifiedKey !== policyKey(requiredPolicy())
    ) {
      return "unverified";
    }
    return "blocked";
  }
  // Traffic is allowed: describe the ACKNOWLEDGED route that is in force (never
  // the live intention, which may be a pending relaxation).
  return displayStatus(committedState);
}

/** Diagnostics only. Policy values, level-of-control strings, counters, reason
 * codes; never endpoints, usernames or URLs. */
interface DebugInfo {
  safetyReason: string;
  required: string;
  verifiedKey: string | null;
  enforcementKey: string | null;
  pathProven: boolean;
  applyCount: number;
  verifiedCount: number;
  staleCount: number;
  lastControlFailedCall: { failed: boolean; verdict: string } | null;
  lastApply: WebRtcApplyDiag | null;
}
function debugInfo(): DebugInfo {
  return {
    safetyReason,
    required: policyKey(requiredPolicy()),
    verifiedKey: webRtcVerifiedKey,
    enforcementKey,
    pathProven: pathProvenKey !== null,
    applyCount,
    verifiedCount,
    staleCount,
    lastControlFailedCall,
    lastApply: lastApplyDiag
  };
}

/** Common state fields shared by success and failure responses (NO `ok` key,
 * so spreading it can never overwrite the discriminant — T2-01). */
function baseResponse(): {
  state: ProxyManagerState;
  mode: ReturnType<typeof connectionMode>;
  status: DisplayStatus;
  corrupt: boolean;
  /** "loading" until the saved state was read; "failed" when it could not be. */
  init: "loading" | "ready" | "failed";
  /** True while a live intention is awaiting its durable acknowledgement. */
  pending: boolean;
  /** The route the registered callbacks currently authorize. */
  route: AuthorizedRoute;
  /** True only when the EFFECTIVE WebRTC value was read back as the required policy. */
  webRtcVerified: boolean;
  /**
   * The browser-level route (ADR-0058): what the decision calls for, what was
   * last read back from the browser (null: unverified or mid-change), and
   * whether they agree. While they do not, everything is blocked.
   */
  baseRoute: { wanted: BaseRoute; verified: BaseRoute | null; inPlace: boolean };
  /** Extension-side diagnostics (no secrets): why the latch is in its state. */
  debug: DebugInfo;
} {
  return {
    state,
    mode: connectionMode(state, stateCorrupt, routingDecision().cancel),
    status: effectiveStatus(),
    corrupt: stateCorrupt,
    init: !initialized ? "loading" : loadFailed ? "failed" : "ready",
    pending: transitionPending(),
    route: authorizedRoute(),
    webRtcVerified: webRtcVerifiedKey !== null && webRtcVerifiedKey === policyKey(requiredPolicy()),
    baseRoute: { wanted: wantedBaseRoute(), verified: baseRoute.verified, inPlace: baseRoute.inPlace },
    debug: debugInfo()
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
 * can simply re-read state; a real write failure asks the user to retry; a
 * state the loader would not accept back is refused as invalid-state. */
function persistError(e: unknown): string {
  const msg = e instanceof Error ? e.message : String(e);
  if (msg === "superseded") return "superseded";
  if (msg.startsWith("invalid-state")) return "invalid-state";
  return "storage-write-failed";
}

/**
 * Validate and rebuild a proxy payload from an untrusted message. Returns the
 * clean config, null for "no proxy", or undefined when the shape is wrong. Only
 * known fields with the right types survive, so nothing unexpected is ever
 * persisted.
 */
function sanitizeProxyPayload(raw: unknown): ProxyConfig | null | undefined {
  if (raw === null) return null;
  if (typeof raw !== "object" || Array.isArray(raw)) return undefined;
  const r = raw as Record<string, unknown>;
  if (typeof r["type"] !== "string" || typeof r["host"] !== "string" ||
      typeof r["port"] !== "number" || typeof r["proxyDNS"] !== "boolean") {
    return undefined;
  }
  if (r["username"] !== undefined && typeof r["username"] !== "string") return undefined;
  if (r["checkUrl"] !== undefined && typeof r["checkUrl"] !== "string") return undefined;
  const cfg: ProxyConfig = {
    type: r["type"] as ProxyConfig["type"],
    host: r["host"],
    port: r["port"],
    proxyDNS: r["proxyDNS"]
  };
  if (typeof r["username"] === "string") cfg.username = r["username"];
  if (typeof r["checkUrl"] === "string") cfg.checkUrl = r["checkUrl"];
  return cfg;
}

async function handleMessage(msg: PopupMessage): Promise<unknown> {
  if (typeof msg !== "object" || msg === null) {
    return { ok: false, error: "invalid-request" };
  }
  // A read is always safe. Anything that mutates reduces over the in-memory
  // state, which is only the user's saved configuration AFTER the initial load:
  // before that it is the fail-closed default, and writing it would replace
  // the stored config with defaults.
  if (msg.cmd !== "getState" && !initialized) {
    return errResponse("not-ready");
  }
  switch (msg.cmd) {
    case "getState":
      return okResponse();
    case "setProxy": {
      const proxy = sanitizeProxyPayload(msg.proxy);
      const proxyEnabled = msg.proxyEnabled;
      if (proxy === undefined || typeof proxyEnabled !== "boolean") {
        return errResponse("invalid-request");
      }
      const reason = rejectProxyConfig(proxy);
      if (reason !== null) {
        // Rejected config: the caller MUST see ok:false and the real reason.
        return errResponse(reason);
      }
      if (proxy === null && proxyEnabled) {
        // "Route through the proxy" with no proxy is not a state; it would block
        // everything while claiming to be configured.
        return errResponse("proxy-required");
      }
      // IMMEDIATE REVOCATION (a different event from installation): a request to
      // change the endpoint closes protected routing in this synchronous turn,
      // before the write is even queued. This does NOT certify or install
      // anything: the new identity becomes the installed one only when its write
      // is acknowledged, and it then needs its OWN probe (keys differ). A
      // rejected write leaves the old config installed and re-proven by the
      // re-probe rollbackRevoke() schedules.
      revokeSafety("config-change-requested");
      pendingConfigChanges++;
      if (activeProbeController) activeProbeController.abort();
      try {
        // ADR-0058: put the start-up block back BEFORE the new intention is
        // written, so leaving direct browsing has no moment where a proxy is
        // expected and the browser-level route is still open. (Routing through
        // this extension is already denied: a verified "direct" is not what
        // the pending state calls for.) A normal profile that only saves or
        // clears a proxy gets the direct route back by the sync below.
        await baseRoute.close();
        // Reducer runs against the last ACKNOWLEDGED durable state (T5-03), so a
        // proxy write started while another mutation is pending composes on the
        // committed baseline, not on a speculative value.
        //
        // Semantics (every result is a state the loader accepts back unchanged):
        //   proxy + enabled   -> "proxy" choice, routed through the proxy.
        //   proxy + disabled  -> from "normal": config saved, browsing stays
        //                        normal. Otherwise PAUSED: config kept, traffic
        //                        BLOCKED (kill switch forced on) until the user
        //                        re-enables it or explicitly chooses normal.
        //   no proxy          -> config removed. A profile that was using a proxy
        //                        returns to "unset" (blocked until the user
        //                        chooses); a normal profile stays normal.
        await commit((base) => {
          const common = {
            ...base,
            proxy,
            proxyEnabled,
            // Reset health on reconfiguration: must re-prove the path. Until the
            // next successful probe, fail-closed treats it as not-yet-safe.
            health: "unknown" as const,
            consecutiveFailures: 0,
            // Entering/altering a protected config: enforcement is unverified until
            // a fresh apply confirms it (pending transitions block in protected mode).
            webRtcControlFailed: true
          };
          if (proxy !== null && proxyEnabled) {
            return { ...common, connectionChoice: "proxy" as const };
          }
          if (proxy !== null) {
            return base.connectionChoice === "normal"
              ? { ...common, connectionChoice: "normal" as const }
              : { ...common, connectionChoice: "proxy" as const, killSwitch: true };
          }
          return base.connectionChoice === "normal"
            ? { ...common, connectionChoice: "normal" as const }
            : { ...common, connectionChoice: "unset" as const, killSwitch: true };
        });
      } catch (e) {
        // Not durably saved: report failure so the caller does not believe the
        // proxy is configured. commit() already restored the acknowledged state
        // and ran rollbackRevoke() (fresh apply + readback, obsolete verification
        // dropped, re-probe of whatever is installed).
        //
        // Merge note (main review F4): runProbe() refuses while a proxy change is
        // pending, and this change is still counted until the finally below. Re-run
        // the probe of the restored config once it has settled, so the guard can
        // never leave the rolled-back proxy unprobed.
        queueMicrotask(() => { void runProbe(); });
        // Settle the browser-level route for the state that was restored.
        await baseRoute.sync();
        return errResponse(persistError(e));
      } finally {
        pendingConfigChanges--;
      }
      // An explicit setProxy replaces the record knowingly: it ends both a
      // corrupt-record and an unreadable-record state.
      stateCorrupt = false;
      loadFailed = false;
      // ADR-0058: settle the browser-level route for the state that was
      // written (a normal profile goes back to direct; anything else keeps the
      // block). Unverified => routing stays denied, and the caller is told.
      const routeOk = await baseRoute.sync();
      await enforcement.request();
      void runProbe();
      return routeOk ? okResponse() : errResponse("base-route-unverified");
    }
    case "setKillSwitch": {
      const killSwitch = msg.killSwitch;
      if (typeof killSwitch !== "boolean") {
        return errResponse("invalid-request");
      }
      if (loadFailed) {
        // The saved configuration could not be read; do not overwrite it with a
        // default-derived record. Re-choose explicitly (setProxy / chooseNormal).
        return errResponse("storage-unreadable");
      }
      if (stateCorrupt) {
        // P3: the stored record is corrupt and the in-memory state is a
        // fail-closed STAND-IN, not the user's record. A lone toggle would write
        // that stand-in over the record (destroying a saved proxy) and, with the
        // kill switch off, could open direct. Only an explicit re-choice
        // (setProxy / chooseNormal), which replaces the record knowingly, may
        // leave this state.
        return errResponse("state-corrupt");
      }
      try {
        // ADR-0058: switching the kill switch ON expects protection, so the
        // browser-level route is closed first. Switching it off re-opens the
        // route only after the durable write, below.
        if (killSwitch) await baseRoute.close();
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
      // Explicit choice: normal/direct browsing with hardening. This is a
      // deliberate user decision (distinct from an invalid-config fallback), so
      // the kill switch is turned off and the choice recorded. It is also the
      // ONE way out of a proxy / paused / blocked profile, so a user is never
      // permanently blocked. A saved proxy config is kept (not enabled).
      // Transactional: acknowledge success ONLY after the choice is durably
      // written AND still current (OBT4-06). On a write failure we return
      // ok:false so the welcome page stays visible with a retry — a fresh user
      // who "chose normal" but whose choice was NOT saved must not be told it
      // succeeded (a restart would forget it and fail closed).
      const firstChoice =
        committedState.connectionChoice === "unset" && !stateCorrupt && !loadFailed;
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
          proxy: base.proxy,
          killSwitch: false,
          health: "unknown",
          consecutiveFailures: 0
        }));
      } catch (e) {
        await baseRoute.sync();
        return errResponse(persistError(e));
      }
      loadFailed = false;
      stateCorrupt = false;
      // ADR-0058: only NOW, with the choice acknowledged as durable and the
      // direct route authorized by the routing decision, lift the browser's
      // start-up block. If it cannot be lifted, or the lift cannot be read
      // back, the browser stays blocked and the caller is told (the welcome
      // page stays open with the error instead of closing on a browser that
      // cannot load anything).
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

/**
 * Load again the pages that were requested before the start-up block was lifted
 * (ADR-0058). Runs once, right after the first lift of a session in normal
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
  // ADR-0058: the browser came up with its start-up block in place. Now that
  // the saved state is known, keep and verify that block (anything that is not
  // an authorized direct route) or lift it (an acknowledged, explicit normal
  // choice). Until this resolves, routingDecision() denies everything.
  await baseRoute.sync();
  // With no choice made the browser is offline by design, on EVERY start, not
  // only the first. Show the page where the choice is made, so a user who
  // closed it last time is not left with a browser that loads nothing and no
  // explanation.
  if (committedState.connectionChoice === "unset" && !stateCorrupt && !loadFailed) {
    openWelcomeOnce();
  }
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
/** Test-only: the route the two registered callbacks currently authorize. */
export function authorizedRouteNow(): AuthorizedRoute { return authorizedRoute(); }
/** Test-only: why the synchronous safety latch is currently closed. */
export function safetyDenyReason(): string { return currentlyCertified() ? "" : safetyReason; }
/** Test-only: the browser-level route last read back (ADR-0058), or null. */
export function verifiedBaseRoute(): string | null { return baseRoute.verified; }
