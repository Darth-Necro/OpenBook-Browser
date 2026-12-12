// SPDX-License-Identifier: MPL-2.0
// ADR-0058 - restart. The browser resets its proxy prefs to the start-up block
// on every launch (AutoConfig clears the user values), so a profile that chose
// normal browsing comes up BLOCKED at the browser level; the extension lifts it
// only once it has read that stored choice. A profile in proxy mode comes up
// blocked and stays blocked at the browser level.
import test from "node:test";
import assert from "node:assert/strict";
import { BLACKHOLE_PROXY } from "../src/proxy.js";
import { classifyBaseRoute } from "../src/baseroute.js";
import { installMock, tick, pageRequest, browserRequest, type MockCtl } from "./txnhelpers.js";

const mock: MockCtl = installMock();
mock.store["proxyManagerState"] = {
  schemaVersion: 2, connectionChoice: "normal", proxyEnabled: false, proxy: null,
  killSwitch: false, health: "unknown", consecutiveFailures: 0, webRtcControlFailed: false
};
mock.gateInitialGet = true; // a slow profile disk: the stored choice is not known yet

test("restart in normal mode: blocked until the stored choice is read, then lifted and verified", async () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const mod: any = await import("../src/background.js");
  await tick(); await tick();
  assert.equal(mod.isInitialized(), false);
  assert.equal(classifyBaseRoute(mock.proxySettings), "blocked",
    "nothing lifts the browser-level block before the stored state is read");
  assert.equal(mock.proxySettingsSets.length, 0);
  assert.equal(mock.onBeforeRequest!(pageRequest()).cancel, true);
  assert.deepEqual(mock.onProxyRequest!(browserRequest()), BLACKHOLE_PROXY);
  // A link handed over by another application while the browser was closed:
  // a top-level load in tab 3, refused because start-up has not settled.
  const early = { url: "https://handed-over.test/article", tabId: 3, type: "main_frame" };
  assert.equal(mock.onBeforeRequest!(early as never).cancel, true);
  // A sub-resource and browser-internal traffic are refused too, and never replayed.
  assert.equal(mock.onBeforeRequest!({ url: "https://x.test/a.js", tabId: 3, type: "script" } as never).cancel, true);
  assert.equal(mock.onBeforeRequest!({ url: "http://ocsp.test/", tabId: -1, type: "main_frame" } as never).cancel, true);
  // A restored tab that failed against the browser-level block before this
  // extension's listener existed (it shows a proxy error but keeps its URL),
  // a discarded one, and the extension's own page.
  mock.tabs = [
    { id: 3, url: "about:blank" },
    { id: 4, url: "https://restored.test/" },
    { id: 5, url: "https://sleeping.test/", discarded: true },
    { id: 6, url: "moz-extension://test/home.html" }
  ];
  assert.deepEqual(mock.tabUpdates, [], "nothing is loaded while the route is closed");

  mock.releaseInitialGet!();
  for (let i = 0; i < 25; i++) await tick();
  assert.equal(mod.isInitialized(), true);
  assert.equal(classifyBaseRoute(mock.proxySettings), "direct");
  assert.equal(mod.verifiedBaseRoute(), "direct");
  assert.equal(mock.onBeforeRequest!(pageRequest()).cancel, false);
  assert.equal(mock.onProxyRequest!(pageRequest()).type, "direct");

  // The pages that could not load during start-up are loaded now - once.
  assert.deepEqual(mock.tabUpdates, [{ tabId: 3, url: "https://handed-over.test/article" }],
    "the refused top-level page is loaded after the lift (and only that one)");
  assert.deepEqual(mock.tabReloads, [4],
    "the tab that failed against the browser-level block is reloaded; discarded and non-web tabs are left alone");
  assert.deepEqual(mock.tabCreates, [], "a profile that has chosen is not shown the welcome page again");
  // After start-up has settled nothing more is remembered for replay.
  mock.proxySettingsGetError = new Error("unavailable");
  await mod.handleMessage({ cmd: "probeNow" });
  assert.equal(mock.onBeforeRequest!({ url: "https://later.test/", tabId: 9, type: "main_frame" } as never).cancel, true);
  mock.proxySettingsGetError = null;
  await mod.handleMessage({ cmd: "probeNow" });
  for (let i = 0; i < 10; i++) await tick();
  assert.equal(mock.tabUpdates.length, 1, "a page refused after start-up is not replayed later");
});
