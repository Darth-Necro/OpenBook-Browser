// SPDX-License-Identifier: MPL-2.0
// T5-03 regression (returning user): a returning PROXY user whose write fails
// must NOT be dropped to direct. Rollback goes to the last ACKNOWLEDGED durable
// state — here the loaded proxy config (health unknown => blocking) — never to a
// speculative value or allow-direct. Own file => fresh background boot; disk is
// seeded BEFORE import so loadState() adopts the proxy record as committed.
import test from "node:test";
import assert from "node:assert/strict";
import { decideRequest } from "../src/failclosed.js";
import { installMock, tick, type MockCtl } from "./txnhelpers.js";

const mock: MockCtl = installMock();
// Seed disk with a returning proxy user (killSwitch on, valid SOCKS proxy). No
// checkUrl: the proxy can never self-certify healthy, so it stays deterministically
// blocked (isolates these rollback scenarios from the probe path) — and a
// returning proxy user who is blocked-until-proven must still never go direct.
mock.store["proxyManagerState"] = {
  schemaVersion: 2, connectionChoice: "proxy", proxyEnabled: true,
  proxy: { type: "socks", host: "127.0.0.1", port: 9050, proxyDNS: true },
  killSwitch: true, health: "healthy", consecutiveFailures: 0, webRtcControlFailed: false
};

// eslint-disable-next-line @typescript-eslint/no-explicit-any
let mod: any;

async function waitForGated(n: number): Promise<void> {
  for (let i = 0; i < 50 && mock.gatedSets.length < n; i++) await tick();
}

test("boot: returning proxy user loads with a proxy committed baseline (blocking, not direct)", async () => {
  mod = await import("../src/background.js");
  await tick(); await tick(); await tick();
  const st = mod.getState();
  assert.equal(st.connectionChoice, "proxy", "loaded the returning proxy choice");
  assert.equal(st.proxyEnabled, true, "proxy enabled");
  // Health is forced unknown on load (never trust persisted healthy) => blocked.
  assert.equal(mod.wouldCancel(), true, "returning proxy user is blocked until re-proven, never direct");
  assert.equal(mod.getCommittedState().connectionChoice, "proxy", "committed baseline is the proxy record");
  // Drain init-time gated writes so scenarios start clean.
  mock.gateSets = true;
  await waitForGated(0);
  while (mock.gatedSets.length) mock.gatedSets.shift()!.resolve();
  await tick(); await tick();
});

test("T5-03: a FAILED chooseNormal for a returning proxy user rolls back to the proxy, NEVER to direct", async () => {
  mock.gateSets = true;
  mock.gatedSets = [];
  const pNormal = mod.handleMessage({ cmd: "chooseNormal" });
  await waitForGated(1);
  // Reject the normal write.
  mock.gatedSets.shift()!.reject(new Error("QuotaExceededError"));
  const res = await pNormal;
  await tick(); await tick();

  assert.equal(res.ok, false, "failed normal write => ok:false");
  const st = mod.getState();
  assert.equal(mod.wouldCancel(), true,
    "a failed normal write dropped a returning proxy user to direct (T5-03)");
  assert.notEqual(decideRequest(mod.getCommittedState()).reason, "allow-direct",
    "rollback anchor is the acknowledged proxy record, never allow-direct");
  assert.equal(st.connectionChoice, "proxy", "rolled back to the acknowledged proxy choice");
  assert.equal(st.proxyEnabled, true, "proxy intent preserved");
  // Disk still shows the returning proxy record (normal write never landed).
  assert.equal((mock.store["proxyManagerState"] as { connectionChoice?: string }).connectionChoice, "proxy",
    "no durable normal on disk; acknowledged proxy record intact");
  mock.gateSets = false;
});

test("T5-03: overlapping options+onboarding (setProxy fails, chooseNormal fails) — stays on committed proxy", async () => {
  mock.gateSets = true;
  mock.gatedSets = [];
  const B = { type: "socks", host: "127.0.0.1", port: 9150, proxyDNS: true, checkUrl: "https://b.check/" };
  // Options page reconfigures to B; onboarding welcome fires chooseNormal.
  const pProxy = mod.handleMessage({ cmd: "setProxy", proxy: B, proxyEnabled: true });
  await waitForGated(1);
  const pNormal = mod.handleMessage({ cmd: "chooseNormal" });
  // Both writes fail.
  mock.gatedSets.shift()!.reject(new Error("QuotaExceededError"));
  const rProxy = await pProxy;
  await waitForGated(1);
  mock.gatedSets.shift()!.reject(new Error("QuotaExceededError"));
  const rNormal = await pNormal;
  await tick(); await tick();

  assert.equal(rProxy.ok, false);
  assert.equal(rNormal.ok, false);
  const st = mod.getState();
  assert.equal(mod.wouldCancel(), true,
    "overlapping failed writes dropped to direct (T5-03)");
  // Rolled back to the last acknowledged durable state (the original proxy A).
  assert.equal(st.connectionChoice, "proxy");
  mock.gateSets = false;
});
