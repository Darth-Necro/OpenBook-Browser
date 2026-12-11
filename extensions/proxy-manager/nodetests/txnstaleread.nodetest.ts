// SPDX-License-Identifier: MPL-2.0
// OBT4-06B: a stale INITIAL storage read must NOT overwrite a NEWER committed
// choice. Startup begins reading state (parked); the user picks normal and it
// commits durably; then the old initial read resolves. It must be DISCARDED —
// the runtime must still reflect the committed normal choice, never revert to
// unset/blocked. Own file => the background module boots fresh here.
import test from "node:test";
import assert from "node:assert/strict";
import { isNormalConfirmed } from "../src/welcome.js";
import { installMock, tick } from "./txnhelpers.js";

const mock = installMock();
// Seed disk with a returning (unset, fail-closed) profile so a winning stale
// read would demonstrably clobber the just-made choice.
mock.store["proxyManagerState"] = {
  schemaVersion: 2, connectionChoice: "unset", proxyEnabled: false, proxy: null,
  killSwitch: true, health: "unknown", consecutiveFailures: 0, webRtcControlFailed: true
};
mock.gateInitialGet = true; // hold init()'s loadState read open

test("OBT4-06B (Track C F6): a mutation arriving while the initial read is pending is refused, so a stale read can never clobber a choice and the choice can never clobber the saved config", async () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const mod: any = await import("../src/background.js");
  await tick(); await tick(); // init() is now parked inside the gated get
  assert.ok(!mod.isInitialized(), "init must still be pending (read gated)");

  // DELIBERATE CHANGE (Track C): this test used to commit "normal" WHILE the read
  // was parked and expect it to win over the late read. That ordering was itself
  // the defect: the mutation reduced over the fail-closed DEFAULT and overwrote the
  // user's stored configuration. Mutations are now refused until the saved state
  // has loaded; the generation guard in loadState() remains as defense in depth.
  const res = await mod.handleMessage({ cmd: "chooseNormal" });
  assert.equal(isNormalConfirmed(res), false, "no choice is acknowledged before the saved state is loaded");
  assert.equal(res.error, "not-ready");
  assert.equal(mod.getState().connectionChoice, "unset", "still the fail-closed default");
  assert.equal(mod.wouldCancel(), true, "traffic stays blocked while the load is pending");
  assert.equal((mock.store["proxyManagerState"] as { connectionChoice?: string }).connectionChoice, "unset",
    "disk still holds the saved record: nothing was overwritten");

  // Release the initial read: the saved record loads, then the user can choose.
  assert.ok(mock.releaseInitialGet, "the initial get should have been gated");
  mock.releaseInitialGet!();
  await tick(); await tick(); await tick();
  assert.equal(mod.isInitialized(), true, "init completed after the read resolved");
  const after = await mod.handleMessage({ cmd: "chooseNormal" });
  assert.equal(isNormalConfirmed(after), true, "once loaded, the committed choice succeeds durably");
  assert.equal(mod.getState().connectionChoice, "normal");
  assert.equal((mock.store["proxyManagerState"] as { connectionChoice?: string }).connectionChoice, "normal");
});
