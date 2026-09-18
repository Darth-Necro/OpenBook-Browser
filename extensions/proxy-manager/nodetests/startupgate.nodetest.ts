// SPDX-License-Identifier: MPL-2.0
// Startup-ordering guard for the shared routing decision (OB6-03 context).
//
// Both callbacks are registered SYNCHRONOUSLY at module top level, before the
// persisted state is read. A request racing extension startup (session restore
// is the realistic case) must therefore be blocked by BOTH — the fail-closed
// default — and must only reach direct once the stored choice has actually been
// read. This exercises the registered callbacks, not any helper.
import test from "node:test";
import assert from "node:assert/strict";
import { BLACKHOLE_PROXY } from "../src/proxy.js";
import { installMock, tick, pageRequest, browserRequest, type MockCtl } from "./txnhelpers.js";

const mock: MockCtl = installMock();
// A profile that HAS chosen normal/direct browsing...
mock.store["proxyManagerState"] = {
  schemaVersion: 2, connectionChoice: "normal", proxyEnabled: false, proxy: null,
  killSwitch: false, health: "unknown", consecutiveFailures: 0, webRtcControlFailed: true
};
// ...whose startup read is parked, modelling a slow profile disk.
mock.gateInitialGet = true;

test("requests racing extension startup are blocked by BOTH registered callbacks", async () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const mod: any = await import("../src/background.js");
  await tick(); await tick();
  assert.ok(!mod.isInitialized(), "the startup read is still parked");
  assert.ok(mock.onBeforeRequest && mock.onProxyRequest,
    "both routing callbacks must be registered BEFORE the state is read");

  assert.equal(mock.onBeforeRequest!(pageRequest()).cancel, true,
    "a request racing startup must be cancelled");
  assert.deepEqual(mock.onProxyRequest!(pageRequest()), BLACKHOLE_PROXY,
    "and the proxy handler must answer the dead end, not direct");
  assert.deepEqual(mock.onProxyRequest!(browserRequest()), BLACKHOLE_PROXY,
    "browser-initiated traffic racing startup must not egress either");

  // Release the read: the stored, explicit normal choice now governs.
  mock.releaseInitialGet!();
  for (let i = 0; i < 12; i++) await tick();
  assert.equal(mod.isInitialized(), true, "startup completed");
  assert.equal(mock.onBeforeRequest!(pageRequest()).cancel, false,
    "an explicit, durable normal choice permits browsing once it is read");
  assert.equal(mock.onProxyRequest!(pageRequest()).type, "direct",
    "and both callbacks agree it is plain direct browsing");
});
