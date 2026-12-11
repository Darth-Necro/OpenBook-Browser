// SPDX-License-Identifier: MPL-2.0
// Review finding F3: a WebRTC drift event that fires before the INITIAL storage
// read completes must not replace the saved proxy state with defaults. The
// in-memory revocation still happens immediately (fail closed); only the durable
// mirror waits for the load. Own file => fresh background boot.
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
mock.gateInitialGet = true;

test("F3: a drift event racing the initial read does not erase the saved proxy", async () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const mod: any = await import("../src/background.js");
  await tick(); await tick();
  assert.ok(!mod.isInitialized(), "the initial read is still parked");

  mock.onWebRtcChange!({ value: true, levelOfControl: "controlled_by_this_extension" });
  for (let i = 0; i < 10; i++) await tick();
  assert.equal(mod.wouldCancel(), true, "traffic stays blocked while the read is pending");

  mock.releaseInitialGet!();
  for (let i = 0; i < 30; i++) await tick();

  const stored = mock.store["proxyManagerState"] as {
    connectionChoice?: string; proxy?: { host?: string } | null;
  };
  assert.equal(stored.connectionChoice, "proxy", "saved connection choice survives the drift");
  assert.equal(stored.proxy?.host, "10.0.0.1", "saved proxy survives the drift");
  assert.equal(mod.getState().proxy?.host, "10.0.0.1", "live proxy matches the saved one");
});
