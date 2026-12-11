// SPDX-License-Identifier: MPL-2.0
// Track C / proxy F6: a mutating message that arrives before the initial load
// finishes must not overwrite the stored configuration with defaults. Reads stay
// allowed; mutations are refused with "not-ready" until the saved state is in.
import test from "node:test";
import assert from "node:assert/strict";
import { mockWithWebrtc, settle, P } from "./statehelpers.js";

const { mock } = mockWithWebrtc();
const seed = {
  schemaVersion: 2, connectionChoice: "proxy", proxyEnabled: true, proxy: P, killSwitch: true,
  health: "healthy", consecutiveFailures: 0, webRtcControlFailed: false
};
mock.store["proxyManagerState"] = JSON.parse(JSON.stringify(seed));
mock.gateInitialGet = true;

test("F6: mutations before the initial load are refused and the stored config is untouched", async () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const mod: any = await import("../src/background.js");
  await settle();
  assert.equal(mod.isInitialized(), false);
  const before = mock.setCount;
  for (const msg of [
    { cmd: "setKillSwitch", killSwitch: false },
    { cmd: "setProxy", proxy: null, proxyEnabled: false },
    { cmd: "chooseNormal" }
  ]) {
    const r = await mod.handleMessage(msg);
    assert.equal(r.ok, false, JSON.stringify(msg));
    assert.equal(r.error, "not-ready");
  }
  assert.equal(mock.setCount, before, "no storage write happened before the load");
  assert.deepEqual(mock.store["proxyManagerState"], seed, "stored proxy config intact");
  assert.equal((await mod.handleMessage({ cmd: "getState" })).ok, true, "reads stay available");
  mock.releaseInitialGet!();
  await settle();
  assert.equal(mod.isInitialized(), true);
  assert.equal(mod.getState().proxy.host, P.host, "the saved config loaded, not defaults");
  assert.equal(mod.getState().connectionChoice, "proxy");
  assert.equal((await mod.handleMessage({ cmd: "setKillSwitch", killSwitch: true })).ok, true, "after the load, commands work");
});
