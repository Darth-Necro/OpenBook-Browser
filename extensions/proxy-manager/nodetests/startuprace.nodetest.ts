// SPDX-License-Identifier: MPL-2.0
// Review finding F2: a popup message that arrives while the INITIAL storage read
// is still pending must not overwrite a returning user's saved proxy config with
// a default-based record. The mutation waits for the load, then reduces over the
// LOADED state, so the saved proxy survives. Own file => fresh background boot.
import test from "node:test";
import assert from "node:assert/strict";
import { installMock, tick } from "./txnhelpers.js";

const mock = installMock();
const saved = {
  schemaVersion: 2, connectionChoice: "proxy", proxyEnabled: true,
  proxy: { type: "socks", host: "10.0.0.1", port: 1080, proxyDNS: true, checkUrl: "https://c.example/" },
  killSwitch: true, health: "unknown", consecutiveFailures: 0, webRtcControlFailed: true
};
mock.store["proxyManagerState"] = JSON.parse(JSON.stringify(saved));
mock.gateInitialGet = true; // park the initial read

test("F2: a message racing the initial read does not erase the saved proxy", async () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const mod: any = await import("../src/background.js");
  await tick(); await tick();
  assert.ok(!mod.isInitialized(), "the initial read is still parked");

  // The popup message races the read. It must not complete until the load has.
  const pending = mod.handleMessage({ cmd: "setKillSwitch", killSwitch: false });
  for (let i = 0; i < 5; i++) await tick();

  mock.releaseInitialGet!();
  await pending;
  for (let i = 0; i < 20; i++) await tick();

  const stored = mock.store["proxyManagerState"] as {
    connectionChoice?: string; proxy?: { host?: string } | null;
  };
  assert.equal(stored.connectionChoice, "proxy", "saved connection choice survives the race");
  assert.equal(stored.proxy?.host, "10.0.0.1", "saved proxy survives the race");
  assert.equal(mod.getState().proxy?.host, "10.0.0.1", "live proxy matches the saved one");
});
