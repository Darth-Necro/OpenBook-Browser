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

test("OBT4-06B: a late-resolving initial read cannot clobber a committed choice", async () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const mod: any = await import("../src/background.js");
  await tick(); await tick(); // init() is now parked inside the gated get
  assert.ok(!mod.isInitialized(), "init must still be pending (read gated)");

  // User commits "normal" WHILE the initial read is pending.
  const res = await mod.handleMessage({ cmd: "chooseNormal" });
  assert.equal(isNormalConfirmed(res), true, "the committed choice succeeds durably");
  assert.equal(mod.getState().connectionChoice, "normal");
  assert.equal(mod.getState().killSwitch, false);

  // Release the STALE initial read; it must be discarded, not applied.
  assert.ok(mock.releaseInitialGet, "the initial get should have been gated");
  mock.releaseInitialGet!();
  await tick(); await tick(); await tick();

  const st = mod.getState();
  assert.equal(st.connectionChoice, "normal", "stale initial read must NOT revert the newer choice");
  assert.equal(st.killSwitch, false, "runtime still reflects the committed normal choice");
  assert.equal(mod.isInitialized(), true, "init completed after the read resolved");
  // Disk still shows normal (the committed write), not the seed.
  assert.equal((mock.store["proxyManagerState"] as { connectionChoice?: string }).connectionChoice, "normal");
});
