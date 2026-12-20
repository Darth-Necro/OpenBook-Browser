// SPDX-License-Identifier: MPL-2.0
// ADR-0058 - restart of a profile that expects protection. The browser comes up
// with the start-up block; a saved proxy profile must keep it for the whole
// session (proxy.onRequest routes to the user's proxy on top of it), so the
// traffic this extension is never asked about - the DNS-over-HTTPS channel -
// has nowhere to go but the dead loopback endpoint, with the proxy up or down.
import test from "node:test";
import assert from "node:assert/strict";
import { BLACKHOLE_PROXY } from "../src/proxy.js";
import { classifyBaseRoute } from "../src/baseroute.js";
import { installMock, tick, pageRequest, browserRequest, type MockCtl } from "./txnhelpers.js";

const mock: MockCtl = installMock();
mock.store["proxyManagerState"] = {
  schemaVersion: 2, connectionChoice: "proxy", proxyEnabled: true,
  proxy: { type: "socks", host: "10.0.0.1", port: 1080, proxyDNS: true, checkUrl: "https://a.check/" },
  killSwitch: true, health: "healthy", consecutiveFailures: 0, webRtcControlFailed: false
};
const settle = async (): Promise<void> => { for (let i = 0; i < 25; i++) await tick(); };

test("restart in proxy mode: the browser-level block is never lifted, proxy up or down", async () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const mod: any = await import("../src/background.js");
  await settle();
  assert.equal(mod.isInitialized(), true);
  assert.equal(mod.verifiedBaseRoute(), "blocked");
  assert.equal(classifyBaseRoute(mock.proxySettings), "blocked");
  // Proxy proven healthy: page requests go to the user's proxy, on top of the block.
  assert.equal(mock.onBeforeRequest!(pageRequest()).cancel, false);
  const info = mock.onProxyRequest!(pageRequest());
  assert.deepEqual([info.type, info.host, info.port, info.proxyDNS], ["socks", "10.0.0.1", 1080, true]);

  // The proxy dies.
  mock.fetchOk = false;
  const res = await mod.handleMessage({ cmd: "probeNow" });
  await settle();
  assert.equal(res.baseRoute.wanted, "blocked");
  assert.equal(res.baseRoute.inPlace, true);
  assert.equal(mock.onBeforeRequest!(pageRequest()).cancel, true);
  assert.deepEqual(mock.onProxyRequest!(browserRequest()), BLACKHOLE_PROXY);
  assert.equal(classifyBaseRoute(mock.proxySettings), "blocked");

  // Pausing the proxy keeps it too.
  await mod.handleMessage({
    cmd: "setProxy", proxyEnabled: false,
    proxy: { type: "socks", host: "10.0.0.1", port: 1080, proxyDNS: true, checkUrl: "https://a.check/" }
  });
  await settle();
  assert.equal(classifyBaseRoute(mock.proxySettings), "blocked");
  assert.ok(!mock.proxySettingsSets.some((v) => v.proxyType === "none"),
    "no state of a proxy profile may ask the browser for the direct route");
  assert.deepEqual(mock.tabCreates, [], "a profile that has chosen is not shown the welcome page");
});
