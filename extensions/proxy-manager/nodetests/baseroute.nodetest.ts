// SPDX-License-Identifier: MPL-2.0
// ADR-0058 - the browser-level route under the extension ("block until chosen").
//
// OpenBook starts every launch with all traffic pointed at a dead loopback
// SOCKS endpoint (AutoConfig). These tests drive the REAL background module
// against a mock whose browser.proxy.settings starts as that block, exactly as
// the built 162.0 browser reports it, and assert:
//   * the block is lifted ONLY when the background's own routing decision
//     authorizes the direct route (ADR-0042: a loaded, ACKNOWLEDGED, explicit
//     normal choice), and so only after the durable write - never for a
//     pending or failed one;
//   * it is kept in every other state (nothing chosen, proxy mode, kill switch);
//   * a lift that cannot be made or cannot be read back leaves everything
//     denied and is reported - never assumed;
//   * leaving normal browsing puts the block back.
// One process, one background module: the scenarios run in order on purpose.
import test from "node:test";
import assert from "node:assert/strict";
import { BLACKHOLE_PROXY } from "../src/proxy.js";
import {
  BLOCKED_SETTINGS, DEAD_END_HOST, DEAD_END_PORT, applyBaseRoute, classifyBaseRoute
} from "../src/baseroute.js";
import {
  installMock, tick, pageRequest, browserRequest, drainGates, STARTUP_BLOCK, type MockCtl
} from "./txnhelpers.js";

const mock: MockCtl = installMock();
const settle = async (): Promise<void> => { for (let i = 0; i < 25; i++) await tick(); };
const SOCKS = { type: "socks", host: "10.0.0.1", port: 1080, proxyDNS: true, checkUrl: "https://a.check/" };

// eslint-disable-next-line @typescript-eslint/no-explicit-any
let mod: any;

test("pure: only the exact start-up block and plain 'none' are recognised", () => {
  assert.equal(classifyBaseRoute(STARTUP_BLOCK), "blocked");
  assert.equal(classifyBaseRoute({ proxyType: "none", socks: "127.0.0.1:9" }), "direct");
  assert.equal(classifyBaseRoute({ ...STARTUP_BLOCK, socks: "127.0.0.1:1080" }), "other",
    "a manual proxy somewhere else is not the block");
  assert.equal(classifyBaseRoute({ ...STARTUP_BLOCK, proxyDNS: false }), "other",
    "the block must resolve names at the (dead) proxy, or DNS would leave");
  assert.equal(classifyBaseRoute({ ...STARTUP_BLOCK, passthrough: "example.test" }), "other",
    "a pass-through list lets named hosts around the block");
  assert.equal(classifyBaseRoute({ ...STARTUP_BLOCK, http: "10.0.0.1:8080" }), "other");
  assert.equal(classifyBaseRoute({ proxyType: "system" }), "other");
  assert.equal(classifyBaseRoute({ proxyType: "autoConfig" }), "other");
  assert.equal(classifyBaseRoute(undefined), "other");
  assert.equal(BLOCKED_SETTINGS.socks, `${DEAD_END_HOST}:${DEAD_END_PORT}`);
  assert.deepEqual([BLACKHOLE_PROXY.host, BLACKHOLE_PROXY.port], [DEAD_END_HOST, DEAD_END_PORT],
    "the per-request dead end and the browser-level block are the same endpoint");
});

test("pure: applyBaseRoute trusts the readback, never set()", async () => {
  const api = (value: unknown, opts: { setThrows?: boolean; ignore?: boolean } = {}) => {
    let cur = value;
    return {
      set: async (d: { value: unknown }) => {
        if (opts.setThrows) throw new Error("proxy.settings requires private browsing permission.");
        if (!opts.ignore) cur = { ...STARTUP_BLOCK, ...(d.value as object) };
        return true;
      },
      get: async () => ({ value: cur as Record<string, unknown> })
    };
  };
  assert.equal(await applyBaseRoute(api(STARTUP_BLOCK), "direct"), true);
  assert.equal(await applyBaseRoute(api(STARTUP_BLOCK, { ignore: true }), "direct"), false,
    "set() resolved but nothing changed: not lifted");
  assert.equal(await applyBaseRoute(api(STARTUP_BLOCK, { setThrows: true }), "direct"), false,
    "set() refused: not lifted");
  assert.equal(await applyBaseRoute(api(STARTUP_BLOCK, { setThrows: true }), "blocked"), true,
    "set() refused but the browser's own default IS the block: verified by readback");
  assert.equal(await applyBaseRoute(api({ proxyType: "none" }, { setThrows: true }), "blocked"), false);
  assert.equal(await applyBaseRoute(undefined, "blocked"), false, "no API: nothing is verified");
  assert.equal(await applyBaseRoute(undefined, "direct"), false);
});

test("fresh profile: the start-up block is kept and nothing is routed", async () => {
  mod = await import("../src/background.js");
  await settle();
  assert.equal(mod.isInitialized(), true);
  assert.equal(mod.getState().connectionChoice, "unset");
  assert.equal(classifyBaseRoute(mock.proxySettings), "blocked", "the browser-level block is still in place");
  assert.ok(!mock.proxySettingsSets.some((v) => v.proxyType === "none"),
    "nothing may lift the block before a choice is made");
  assert.equal(mod.verifiedBaseRoute(), "blocked");
  assert.equal(mock.onBeforeRequest!(pageRequest()).cancel, true);
  assert.deepEqual(mock.onProxyRequest!(browserRequest()), BLACKHOLE_PROXY);
  assert.deepEqual(mock.tabCreates, ["moz-extension://test/welcome.html"],
    "with no choice made the welcome page is shown (once)");
  assert.deepEqual(mock.tabUpdates, [], "nothing is replayed while blocked");
});

test("Start Browsing whose write FAILS: the block is never lifted (no authorization, no lift)", async () => {
  const before = mock.proxySettingsSets.length;
  mock.failNextSet = new Error("disk full");
  const res = await mod.handleMessage({ cmd: "chooseNormal" });
  await settle();
  assert.equal(res.ok, false);
  assert.equal(res.error, "storage-write-failed");
  assert.equal(mod.getCommittedState().connectionChoice, "unset");
  assert.ok(!mock.proxySettingsSets.slice(before).some((v) => v.proxyType === "none"),
    "an unacknowledged normal choice must never ask the browser for the direct route");
  assert.equal(classifyBaseRoute(mock.proxySettings), "blocked");
  assert.equal(res.baseRoute.wanted, "blocked");
  assert.equal(res.status, "blocked");
  assert.equal(mock.onBeforeRequest!(pageRequest()).cancel, true);
  assert.deepEqual(mock.onProxyRequest!(browserRequest()), BLACKHOLE_PROXY);
});

test("Start Browsing: the block is lifted only AFTER the choice is durable", async () => {
  // A page asked for on the command line failed against the start-up block.
  mock.tabs = [{ id: 1, url: "https://asked-for.test/" }, { id: 2, url: "moz-extension://test/welcome.html" }];
  mock.gateSets = true;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let pending: Promise<any>;
  try {
    pending = mod.handleMessage({ cmd: "chooseNormal" });
    await settle();
    assert.equal(mock.gatedSets.length, 1, "the durable write is in flight");
    assert.equal(classifyBaseRoute(mock.proxySettings), "blocked",
      "the browser-level block must NOT be lifted while the choice is not yet durable");
    assert.equal(mock.onBeforeRequest!(pageRequest()).cancel, true);
    mock.gateSets = false;
    mock.gatedSets.shift()!.resolve();
  } finally {
    drainGates(mock);
  }
  const res = await pending;
  assert.equal(res.ok, true);
  assert.equal(res.baseRoute.inPlace, true);
  assert.equal(classifyBaseRoute(mock.proxySettings), "direct", "now - and only now - it is lifted");
  assert.equal(mod.verifiedBaseRoute(), "direct");
  assert.equal(mock.onBeforeRequest!(pageRequest()).cancel, false);
  assert.equal(mock.onProxyRequest!(pageRequest()).type, "direct");
  await settle();
  assert.deepEqual(mock.tabReloads, [1], "the page that failed before the first choice is loaded after it");
});

test("a proxy typed into Settings mid-session is not 'direct': deny, then restore on re-verify", async () => {
  mock.proxySettings = { ...STARTUP_BLOCK, socks: "203.0.113.7:1080" };
  const res = await mod.handleMessage({ cmd: "probeNow" });
  assert.equal(classifyBaseRoute(mock.proxySettings), "direct", "re-verification put the wanted route back");
  assert.equal(res.baseRoute.inPlace, true);
});

test("configuring a proxy puts the block back BEFORE the new intention is written", async () => {
  mock.gateSets = true;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let pending: Promise<any>;
  try {
    pending = mod.handleMessage({ cmd: "setProxy", proxy: SOCKS, proxyEnabled: true });
    await settle();
    assert.equal(mock.gatedSets.length, 1, "the proxy write is in flight");
    assert.equal(classifyBaseRoute(mock.proxySettings), "blocked",
      "the direct route must be closed before a proxy is expected, not after");
    assert.equal(mock.onBeforeRequest!(pageRequest()).cancel, true);
    mock.gateSets = false;
    mock.gatedSets.shift()!.resolve();
  } finally {
    drainGates(mock);
  }
  const res = await pending;
  assert.equal(res.ok, true);
  await settle();
  assert.equal(classifyBaseRoute(mock.proxySettings), "blocked",
    "proxy mode keeps the browser-level block: what the extension never sees dies on loopback");
  assert.equal(mod.verifiedBaseRoute(), "blocked");
  // Healthy probe + verified WebRTC => requests are answered with the user's proxy.
  assert.equal(mock.onBeforeRequest!(pageRequest()).cancel, false);
  const info = mock.onProxyRequest!(pageRequest());
  assert.deepEqual([info.type, info.host, info.port, info.proxyDNS], ["socks", "10.0.0.1", 1080, true]);
});

test("proxy mode with the browser-level block gone: everything is denied until it is back", async () => {
  mock.proxySettingsSetIgnored = true;
  mock.proxySettings = { proxyType: "none" };
  const res = await mod.handleMessage({ cmd: "probeNow" });
  assert.equal(res.baseRoute.inPlace, false);
  assert.equal(mock.onBeforeRequest!(pageRequest()).cancel, true,
    "a proxy is expected but the DoH channel could go direct: deny");
  assert.deepEqual(mock.onProxyRequest!(pageRequest()), BLACKHOLE_PROXY);
  mock.proxySettingsSetIgnored = false;
  const again = await mod.handleMessage({ cmd: "probeNow" });
  assert.equal(again.baseRoute.inPlace, true);
  assert.equal(classifyBaseRoute(mock.proxySettings), "blocked");
  assert.equal(mock.onBeforeRequest!(pageRequest()).cancel, false);
});

test("Start Browsing when the block cannot be lifted: reported, and still denied", async () => {
  mock.proxySettingsSetError = new Error("proxy.settings requires private browsing permission.");
  const res = await mod.handleMessage({ cmd: "chooseNormal" });
  assert.equal(res.ok, false, "the welcome page must not be told it worked");
  assert.equal(res.error, "direct-route-unavailable");
  assert.equal(res.baseRoute.inPlace, false);
  assert.equal(res.baseRoute.wanted, "direct");
  assert.equal(res.status, "blocked", "never reported as direct while the browser-level block is still there");
  assert.equal(res.route.kind, "blocked");
  assert.equal(res.mode, "blocked");
  assert.equal(classifyBaseRoute(mock.proxySettings), "blocked");
  assert.equal(mock.onBeforeRequest!(pageRequest()).cancel, true);
  assert.deepEqual(mock.onProxyRequest!(browserRequest()), BLACKHOLE_PROXY);
  // The retry the welcome page offers works once the browser allows the change.
  mock.proxySettingsSetError = null;
  const retry = await mod.handleMessage({ cmd: "chooseNormal" });
  assert.equal(retry.ok, true);
  await settle();
  assert.deepEqual(mock.tabReloads, [1],
    "choosing normal again later (not the first choice) does not reload the user's open pages");
  assert.equal(classifyBaseRoute(mock.proxySettings), "direct");
  assert.equal(mock.onBeforeRequest!(pageRequest()).cancel, false);
});

test("turning the kill switch on from normal browsing puts the block back", async () => {
  const res = await mod.handleMessage({ cmd: "setKillSwitch", killSwitch: true });
  assert.equal(res.ok, true);
  assert.equal(classifyBaseRoute(mock.proxySettings), "blocked");
  assert.equal(mock.onBeforeRequest!(pageRequest()).cancel, true);
  const off = await mod.handleMessage({ cmd: "setKillSwitch", killSwitch: false });
  assert.equal(off.ok, true);
  assert.equal(classifyBaseRoute(mock.proxySettings), "direct");
});

test("an unreadable setting verifies nothing", async () => {
  mock.proxySettingsGetError = new Error("unavailable");
  const res = await mod.handleMessage({ cmd: "probeNow" });
  assert.equal(res.baseRoute.inPlace, false);
  assert.equal(mock.onBeforeRequest!(pageRequest()).cancel, true);
  mock.proxySettingsGetError = null;
});
