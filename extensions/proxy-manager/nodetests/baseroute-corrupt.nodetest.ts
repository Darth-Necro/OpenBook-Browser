// SPDX-License-Identifier: MPL-2.0
// ADR-0058 - a saved record that SAYS normal browsing but is corrupt. The
// in-memory state is a fail-closed stand-in, direct is not authorized, and the
// browser-level start-up block must stay. Only an explicit re-choice lifts it.
import test from "node:test";
import assert from "node:assert/strict";
import { BLACKHOLE_PROXY } from "../src/proxy.js";
import { classifyBaseRoute } from "../src/baseroute.js";
import { installMock, tick, pageRequest, browserRequest, type MockCtl } from "./txnhelpers.js";

const mock: MockCtl = installMock();
mock.store["proxyManagerState"] = {
  schemaVersion: 2, connectionChoice: "normal", proxyEnabled: false, proxy: null,
  killSwitch: false, health: "bogus"
};
const settle = async (): Promise<void> => { for (let i = 0; i < 25; i++) await tick(); };

test("corrupt 'normal' record: the block stays until the user chooses again", async () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const mod: any = await import("../src/background.js");
  await settle();
  const st = await mod.handleMessage({ cmd: "getState" });
  assert.equal(st.corrupt, true);
  assert.equal(st.status, "corrupt");
  assert.equal(st.baseRoute.wanted, "blocked");
  assert.equal(st.baseRoute.inPlace, true);
  assert.equal(classifyBaseRoute(mock.proxySettings), "blocked");
  assert.equal(mock.proxySettingsSets.filter((v) => v.proxyType === "none").length, 0);
  assert.equal(mock.onBeforeRequest!(pageRequest()).cancel, true);
  assert.deepEqual(mock.onProxyRequest!(browserRequest()), BLACKHOLE_PROXY);

  const res = await mod.handleMessage({ cmd: "chooseNormal" });
  assert.equal(res.ok, true);
  assert.equal(classifyBaseRoute(mock.proxySettings), "direct");
  assert.equal(mock.onBeforeRequest!(pageRequest()).cancel, false);
});
