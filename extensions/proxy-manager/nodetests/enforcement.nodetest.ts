// SPDX-License-Identifier: MPL-2.0
// R4-04 deterministic tests for the versioned WebRTC enforcement controller.
// Runs the REAL enforcement.ts via node:test + type stripping (deps-free).
import test from "node:test";
import assert from "node:assert/strict";
import { WebRtcEnforcement } from "../src/enforcement.js";
import { type WebRtcPolicy } from "../src/leakcontrols.js";

const DISABLE: WebRtcPolicy = { peerConnectionEnabled: false, webRTCIPHandlingPolicy: "disable_non_proxied_udp" };
const ALLOW: WebRtcPolicy = { peerConnectionEnabled: true, webRTCIPHandlingPolicy: "default" };

const tick = () => new Promise((r) => setTimeout(r, 0));

function deferredApply() {
  const pending: Array<{ policy: WebRtcPolicy; resolve: (ok: boolean) => void }> = [];
  const applyPolicy = (policy: WebRtcPolicy) =>
    new Promise<boolean>((resolve) => pending.push({ policy, resolve }));
  return { pending, applyPolicy };
}

test("stale apply result cannot clear a current failure (R4-04 defect #1)", async () => {
  let wantDisable = false; // start: direct mode wants peerConnectionEnabled=true
  const { pending, applyPolicy } = deferredApply();
  const controlFailed: boolean[] = [];
  const e = new WebRtcEnforcement({
    policyForCurrentState: () => (wantDisable ? DISABLE : ALLOW),
    applyPolicy,
    setControlFailed: async (f) => { controlFailed.push(f); }
  });

  const p1 = e.request();          // epoch 1: direct policy, apply pending
  await tick();
  assert.equal(pending.length, 1, "first apply should be in flight");

  wantDisable = true;              // switch to a protected config
  const p2 = e.request();          // epoch 2 (desired now 2)

  pending[0].resolve(true);        // OLD direct apply completes LATE, "successfully"
  await tick();
  // epoch-1 result is stale (desired==2) -> discarded, so no setControlFailed(false)
  assert.equal(pending.length, 2, "second apply should now run after the chain");
  pending[1].resolve(false);       // NEW protected apply FAILS to disable
  await Promise.allSettled([p1, p2]);

  assert.deepEqual(controlFailed, [true],
    "only the current (failed) epoch may write; the stale success must be discarded");
});

test("superseded request that never ran does not apply a stale policy", async () => {
  const applied: WebRtcPolicy[] = [];
  const e = new WebRtcEnforcement({
    policyForCurrentState: () => DISABLE,
    applyPolicy: async (p) => { applied.push(p); return true; },
    setControlFailed: async () => {}
  });
  // Fire three back-to-back before the chain drains; only the latest epoch runs.
  const a = e.request();
  const b = e.request();
  const c = e.request();
  await Promise.allSettled([a, b, c]);
  assert.equal(applied.length, 1, "earlier superseded epochs must be skipped");
});

test("false/rejected apply marks control failed (block in protected mode)", async () => {
  const controlFailed: boolean[] = [];
  const e = new WebRtcEnforcement({
    policyForCurrentState: () => DISABLE,
    applyPolicy: async () => false, // could not verify
    setControlFailed: async (f) => { controlFailed.push(f); }
  });
  await e.request();
  assert.deepEqual(controlFailed, [true], "unverified apply must set control failed");
});

test("verified apply clears the failure", async () => {
  const controlFailed: boolean[] = [];
  const e = new WebRtcEnforcement({
    policyForCurrentState: () => DISABLE,
    applyPolicy: async () => true,
    setControlFailed: async (f) => { controlFailed.push(f); }
  });
  await e.request();
  assert.deepEqual(controlFailed, [false], "verified apply clears the failure");
});

test("onDrift to an unsafe effective value blocks then re-asserts", async () => {
  const controlFailed: boolean[] = [];
  let applyResult = true;
  const applied: WebRtcPolicy[] = [];
  const e = new WebRtcEnforcement({
    policyForCurrentState: () => DISABLE, // we require peerConnectionEnabled=false
    applyPolicy: async (p) => { applied.push(p); return applyResult; },
    setControlFailed: async (f) => { controlFailed.push(f); }
  });
  // effective value drifted to TRUE (a competing controller re-enabled it)
  await e.onDrift(true);
  assert.equal(controlFailed[0], true, "drift must immediately mark control failed (block)");
  assert.ok(applied.length >= 1, "drift must trigger a re-assert apply");
});

test("onDrift matching desired value does not re-assert (no feedback loop with set() echoes)", async () => {
  // Model Firefox 162: every applyPolicy (a BrowserSetting.set) echoes an
  // onChange carrying the already-correct value.
  const controlFailed: boolean[] = [];
  let applies = 0;
  let e!: WebRtcEnforcement;
  e = new WebRtcEnforcement({
    policyForCurrentState: () => DISABLE,
    applyPolicy: async () => {
      applies += 1;
      assert.ok(applies < 20, "set() echo must not re-trigger enforcement forever");
      void e.onDrift(false); // the echo of our own set()
      return true;
    },
    setControlFailed: async (f) => { controlFailed.push(f); }
  });
  await e.request();
  for (let i = 0; i < 5; i++) await tick();
  assert.equal(applies, 1, "one request, one apply");
  assert.deepEqual(controlFailed, [false], "the request records its verified result");
});

test("onDrift matching desired value leaves an in-flight failure to its own request", async () => {
  const controlFailed: boolean[] = [];
  const e = new WebRtcEnforcement({
    policyForCurrentState: () => DISABLE,
    applyPolicy: async () => true,
    setControlFailed: async (f) => { controlFailed.push(f); }
  });
  await e.onDrift(false); // effective already matches desired (disabled)
  assert.deepEqual(controlFailed, [], "a matching value neither blocks nor clears");
});
