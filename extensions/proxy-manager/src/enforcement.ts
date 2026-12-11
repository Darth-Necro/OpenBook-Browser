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
   * drifted). Persists state.webRtcControlFailed. Must be idempotent.
   */
  setControlFailed: (failed: boolean) => Promise<void>;
}

export class WebRtcEnforcement {
  private desired = 0;
  private applied = 0;
  private chain: Promise<void> = Promise.resolve();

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
    const turn = this.chain.then(() => this.run(epoch));
    // Keep the chain alive regardless of individual failures.
    this.chain = turn.catch(() => undefined);
    return turn;
  }

  private async run(epoch: number): Promise<void> {
    // Superseded before this turn even started: a newer request will apply the
    // newer policy — skip so we don't apply a stale policy or write a stale
    // result.
    if (epoch !== this.desired) return;
    const policy = this.deps.policyForCurrentState();
    const ok = await this.deps.applyPolicy(policy);
    // A newer request arrived while we awaited: DISCARD this (stale) result so
    // an old operation can never clear a current failure (R4-04 defect #1).
    if (epoch !== this.desired) return;
    await this.deps.setControlFailed(!ok);
    this.applied = epoch;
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
      // Matches desired: nothing to correct, and NO re-assert. On Firefox 162
      // BrowserSetting.set() fires onChange even when the effective value does
      // not change, so re-asserting here answered every echo of our own set()
      // with another set(): an endless loop in which each request superseded
      // the one before it, no result was ever recorded, and the control flag
      // never cleared (observed on the built 162.0 candidate: the proxy stayed
      // "Blocked — WebRTC peer connection control could not be confirmed").
      // A request already in flight records its own result; the periodic
      // probe-driven re-verification remains the backstop.
      return;
    }
    // Drifted away from the required value: block until re-verified, then
    // re-apply the required policy.
    await this.deps.setControlFailed(true);
    await this.request();
  }
}
