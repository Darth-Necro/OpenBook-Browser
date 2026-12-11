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

test("OBT4-06B: a choice made while the initial read is pending is applied AFTER it and wins", async () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const mod: any = await import("../src/background.js");
  await tick(); await tick(); // init() is now parked inside the gated get
  assert.ok(!mod.isInitialized(), "init must still be pending (read gated)");

  // User picks "normal" WHILE the initial read is pending. Durable mutations
  // now wait for the load (review F2/F3), so it cannot complete yet and, until
  // it does, traffic stays blocked (the fail-closed default).
  const pending = mod.handleMessage({ cmd: "chooseNormal" });
  for (let i = 0; i < 5; i++) await tick();
  assert.equal(mod.wouldCancel(), true, "blocked while the load is pending");
  assert.equal(
    (mock.store["proxyManagerState"] as { connectionChoice?: string }).connectionChoice,
    "unset",
    "nothing is written ahead of the load"
  );

  // Release the read: it is applied first, then the choice commits over it.
  assert.ok(mock.releaseInitialGet, "the initial get should have been gated");
  mock.releaseInitialGet!();
  const res = await pending;
  assert.equal(isNormalConfirmed(res), true, "the committed choice succeeds durably");
  await tick(); await tick(); await tick();

  const st = mod.getState();
  assert.equal(st.connectionChoice, "normal", "the newer choice wins over the loaded seed");
  assert.equal(st.killSwitch, false, "runtime reflects the committed normal choice");
  assert.equal(mod.isInitialized(), true, "init completed after the read resolved");
  assert.equal((mock.store["proxyManagerState"] as { connectionChoice?: string }).connectionChoice, "normal");
});
