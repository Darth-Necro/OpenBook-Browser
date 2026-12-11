// SPDX-License-Identifier: MPL-2.0
// Review finding F4: while a configuration write is still pending, a health
// probe must not run. A probe started in that window would read the OLD proxy's
// check URL under the NEW configuration epoch and could certify a proxy that was
// never probed. Probing resumes after the commit (setProxy schedules it).
import test from "node:test";
import assert from "node:assert/strict";
import { installMock, tick, drainGates, type MockCtl } from "./txnhelpers.js";

const mock: MockCtl = installMock();
mock.store["proxyManagerState"] = {
  schemaVersion: 2, connectionChoice: "proxy", proxyEnabled: true,
  proxy: { type: "socks", host: "10.0.0.1", port: 1080, proxyDNS: true, checkUrl: "https://a.check/" },
  killSwitch: true, health: "unknown", consecutiveFailures: 0, webRtcControlFailed: true
};

test("F4: no probe runs against the old proxy while a new config write is pending", async () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const mod: any = await import("../src/background.js");
  for (let i = 0; i < 20; i++) await tick();
  assert.ok(mod.isInitialized(), "startup finished");
  mock.fetched.length = 0;

  try {
    mock.gateSets = true; // hold durable writes open
    // A slow unrelated write occupies the serialized queue first...
    const slow = mod.handleMessage({ cmd: "setKillSwitch", killSwitch: true });
    for (let i = 0; i < 10; i++) await tick();
    // ...so the proxy change bumps the epoch synchronously but its commit job has
    // not started: live state.proxy is still A while the epoch already names B.
    const B = { type: "socks", host: "10.0.0.2", port: 1080, proxyDNS: true, checkUrl: "https://b.check/" };
    const pending = mod.handleMessage({ cmd: "setProxy", proxy: B, proxyEnabled: true });
    for (let i = 0; i < 10; i++) await tick();
    void slow;

    // Not awaited: on unfixed code the probe's health write queues behind the
    // gated write and would never settle, hiding the real assertion below.
    const probe = mod.handleMessage({ cmd: "probeNow" });
    for (let i = 0; i < 10; i++) await tick();
    void probe;

    assert.equal(
      mock.fetched.some((u) => u.startsWith("https://a.check/")),
      false,
      "the old proxy's check URL must not be probed under the new epoch"
    );
    assert.equal(mod.wouldCancel(), true, "traffic stays blocked while the new config is unproven");
    void pending;
  } finally {
    drainGates(mock);
  }
});
