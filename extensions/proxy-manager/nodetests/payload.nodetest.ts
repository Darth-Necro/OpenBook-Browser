// SPDX-License-Identifier: MPL-2.0
// Track C / proxy F9: message payload TYPES are validated (booleans, proxy
// shape) so a malformed message can neither be persisted nor change routing.
import test from "node:test";
import assert from "node:assert/strict";
import { mockWithWebrtc, settle, P } from "./statehelpers.js";

const { mock } = mockWithWebrtc();
// eslint-disable-next-line @typescript-eslint/no-explicit-any
let mod: any;

test("boot into explicit normal browsing", async () => {
  mod = await import("../src/background.js");
  await settle();
  assert.equal((await mod.handleMessage({ cmd: "chooseNormal" })).ok, true);
  await settle();
});

test("F9: non-boolean / missing killSwitch is refused and nothing changes", async () => {
  const stored = JSON.stringify(mock.store["proxyManagerState"]);
  for (const msg of [{ cmd: "setKillSwitch", killSwitch: "nope" }, { cmd: "setKillSwitch" }, { cmd: "setKillSwitch", killSwitch: 1 }]) {
    const r = await mod.handleMessage(msg);
    assert.equal(r.ok, false, JSON.stringify(msg));
    assert.equal(r.error, "invalid-request");
  }
  assert.equal(JSON.stringify(mock.store["proxyManagerState"]), stored);
  assert.equal(mod.getState().killSwitch, false);
});

test("F9: non-boolean proxyEnabled and malformed proxy shapes are refused", async () => {
  const stored = JSON.stringify(mock.store["proxyManagerState"]);
  const bad = [
    { cmd: "setProxy", proxy: P, proxyEnabled: "yes" },
    { cmd: "setProxy", proxy: P },
    { cmd: "setProxy", proxy: "socks://h:1", proxyEnabled: true },
    { cmd: "setProxy", proxy: { ...P, port: "1080" }, proxyEnabled: true },
    { cmd: "setProxy", proxy: { ...P, proxyDNS: "true" }, proxyEnabled: true },
    { cmd: "setProxy", proxy: { ...P, checkUrl: 5 }, proxyEnabled: true },
    { cmd: "setProxy", proxy: [P], proxyEnabled: true },
    null,
    "setProxy"
  ];
  for (const msg of bad) {
    const r = await mod.handleMessage(msg);
    assert.equal(r.ok, false, JSON.stringify(msg));
  }
  assert.equal(JSON.stringify(mock.store["proxyManagerState"]), stored);
});

test("F9: unexpected extra fields on a valid proxy are never persisted", async () => {
  const r = await mod.handleMessage({ cmd: "setProxy", proxy: { ...P, evil: "x", __proto__: { z: 1 } }, proxyEnabled: true });
  await settle();
  assert.equal(r.ok, true);
  const rec = mock.store["proxyManagerState"] as { proxy: Record<string, unknown> };
  assert.deepEqual(Object.keys(rec.proxy).sort(), ["checkUrl", "host", "port", "proxyDNS", "type"]);
});
