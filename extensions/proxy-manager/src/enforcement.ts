// SPDX-License-Identifier: MPL-2.0
// OpenBook Proxy — versioned, serialized WebRTC enforcement controller (R4-04).
//
// The audit found two enforcement-state defects:
//   1. A stale, older policy operation completing AFTER a newer one could write
//      its result into the current state and CLEAR a current failure
//      (applyState() had no configuration epoch, unlike the health probe).
//   2. A competing settings controller could drift the effective WebRTC value
//      while the extension kept showing "protected" until the next probe (no
//      onChange observation).
//
// This controller fixes both:
//   * Every enforcement request carries a monotonically increasing epoch. Apply
//     operations are SERIALIZED (chained), and a result is written ONLY if its
//     epoch is still the latest desired epoch — a stale operation's result is
//     discarded, so it can never clear a current failure.
//   * onDrift() marks enforcement unverified (blocking in protected mode) and
//     re-asserts. It is a NECESSARY-but-not-sufficient signal: BrowserSetting
//     .onChange does not observe about:config edits, so the periodic probe-driven
//     re-verification (request() on each probe) plus a policy-locked pref remain
//     the backstop. The controller never claims verified without a fresh apply.
//
// This module has NO browser.* calls; the effectful pieces are injected, so the
// race/drift behavior is deterministically unit-testable.

import { type WebRtcPolicy } from "./leakcontrols.js";

export interface EnforcementDeps {
  /** The WebRTC policy the CURRENT state requires (webrtcPolicyFor(state)). */
  policyForCurrentState: () => WebRtcPolicy;
  /** Apply + verify a policy. true == verified applied/safe; false otherwise. */
  applyPolicy: (policy: WebRtcPolicy) => Promise<boolean>;
  /**
   * Record whether WebRTC control is currently UN-verified (failed/pending/
   * drifted). CONTRACT: the synchronous effects (closing/opening the routing
   * latch, the in-memory flag) happen BEFORE this function returns its promise;
   * the returned promise is only the DURABLE mirror write, which may be slow or
   * held. The controller therefore never makes an enforcement apply wait for
   * it (P1): a competing controller flipping peerConnectionEnabled back on must
   * be corrected without waiting for a storage write. Must be idempotent.
   */
  setControlFailed: (failed: boolean) => Promise<void>;
}

export class WebRtcEnforcement {
  private desired = 0;
  private applied = 0;
  private chain: Promise<void> = Promise.resolve();
  /** Outcome of the last turn that WROTE a result (null until one has). */
  private lastVerified: boolean | null = null;

  constructor(private readonly deps: EnforcementDeps) {}

  /** True while a newer configuration has not yet been verified-applied. */
  get isPending(): boolean {
    return this.applied < this.desired;
  }

  /**
   * Request enforcement of the current state's policy. Returns a promise that
   * resolves when THIS request's turn in the serialized chain has finished
   * (whether it wrote a result or was superseded).
   */
  request(): Promise<void> {
    const epoch = ++this.desired;
    // The serialized chain covers apply + the SYNCHRONOUS result only. The
    // durable mirror write (a promise the result carries) is awaited by this
    // request's caller but never by the next apply (P1).
    const stage = this.chain.then(() => this.run(epoch));
    // Keep the chain alive regardless of individual failures.
    this.chain = stage.then(
      () => undefined,
      () => undefined
    );
    return stage.then((r) => (r === null ? undefined : r.mirror));
  }

  private async run(epoch: number): Promise<{ mirror: Promise<void> } | null> {
    // Superseded before this turn even started: a newer request will apply the
    // newer policy — skip so we don't apply a stale policy or write a stale
    // result.
    if (epoch !== this.desired) return null;
    const policy = this.deps.policyForCurrentState();
    const ok = await this.deps.applyPolicy(policy);
    // A newer request arrived while we awaited: DISCARD this (stale) result so
    // an old operation can never clear a current failure (R4-04 defect #1).
    if (epoch !== this.desired) return null;
    const mirror = this.deps.setControlFailed(!ok);
    this.lastVerified = ok;
    this.applied = epoch;
    return { mirror };
  }

  /**
   * Handle an observed change of the effective peerConnectionEnabled value
   * (BrowserSetting.onChange). If it diverges from what the current state
   * requires, mark enforcement unverified (block in protected mode) and
   * re-assert. Returns when the re-assert request's turn completes.
   */
  async onDrift(effectivePeerConnectionEnabled: boolean): Promise<void> {
    const want = this.deps.policyForCurrentState().peerConnectionEnabled;
    if (effectivePeerConnectionEnabled === want) {
      // The effective value is what we need. In the real browser our OWN set()
      // fires this event again (also when the value did not change), so
      // answering every matching event with another request() made apply ->
      // onChange -> request() -> apply a livelock: each new request supersedes
      // the in-flight one, its result is discarded, and enforcement was never
      // verified (observed in Firefox 162: 19033 applies in ~25 s,
      // webRtcControlFailed stuck true, a healthy proxy blocked). A matching
      // value needs no new apply when a verified result already holds or a
      // request is already queued/in flight; only an UNVERIFIED idle
      // controller re-verifies.
      if (this.isPending || this.lastVerified === true) return;
      await this.request();
      return;
    }
    // Drifted away from the required value: block until re-verified, then
    // re-apply the required policy. The apply restores the value, and the
    // resulting (matching) event is quiescent by the branch above.
    // P1: the synchronous half of setControlFailed (latch closed, flag set) runs
    // NOW; the corrective apply is issued immediately and does NOT wait behind
    // the durable mirror write, which may be queued behind a held/slow storage
    // write (WebRTC bypasses webRequest, so "blocked" does not stop a leak: the
    // value must be restored without waiting for storage).
    const mirror = this.deps.setControlFailed(true);
    this.lastVerified = false;
    const reassert = this.request();
    await Promise.all([mirror, reassert]);
  }
}
