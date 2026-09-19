// SPDX-License-Identifier: MPL-2.0
// OB6-04 regression: revocation must be IMMEDIATE and must not queue behind an
// unrelated durable write.
//
// The defect: setControlFailed() persisted through the SAME serialized queue as
// user preferences, and the in-memory flag only changed when that queued job
// STARTED. With any unrelated write held open, a WebRTC drift left the runtime
// reporting health "healthy", webRtcControlFailed false and wouldCancel false —
// i.e. traffic kept flowing through a path whose leak control had just been
// observed to have drifted.
//
// The fix separates three things: the DURABLE user intent (committed through the
// serialized owner, unchanged), the TRANSIENT runtime health, and a SYNCHRONOUS
// safety-deny latch that lives OUTSIDE the persistence queue. Any safety event —
// drift, API failure, unverifiable enforcement, stale enforcement, configuration
// change — closes every protected routing path in the same synchronous turn,
// before any storage await. Re-opening requires a SUCCESSFUL verification for the
// CURRENT configuration epoch plus a valid current routing choice.
//
// Every assertion below is taken on the ACTUAL callbacks background.ts
// registered: browser.webRequest.onBeforeRequest, browser.proxy.onRequest and
// browser.privacy.network.peerConnectionEnabled.onChange.
import test from "node:test";
import assert from "node:assert/strict";
import { BLACKHOLE_PROXY } from "../src/proxy.js";
import {
  installMock, tick, pageRequest, browserRequest, drainGates,
  type MockCtl, type ProxyInfoLike
} from "./txnhelpers.js";

const mock: MockCtl = installMock();

// A RETURNING proxy user, persisted as "healthy". Health must never be trusted
// across a restart: it has to be re-proven by a probe of the CURRENT path.
mock.store["proxyManagerState"] = {
  schemaVersion: 2,
  connectionChoice: "proxy",
  proxyEnabled: true,
  proxy: { type: "socks", host: "127.0.0.1", port: 9050, proxyDNS: true, checkUrl: "https://a.check/" },
  killSwitch: true,
  health: "healthy",
  consecutiveFailures: 0,
  webRtcControlFailed: false
};
// Hold the boot probe's fetch open so the restart round-trip is observable.
mock.gateFetch = true;

// eslint-disable-next-line @typescript-eslint/no-explicit-any
let mod: any;

const PROXY_B = { type: "socks", host: "127.0.0.1", port: 9150, proxyDNS: true };

function ask(details = pageRequest()): { cancelled: boolean; info: ProxyInfoLike } {
  return {
    cancelled: mock.onBeforeRequest!(details).cancel,
    info: mock.onProxyRequest!(details)
  };
}

/** Assert every protected routing path is closed on BOTH registered callbacks. */
function assertClosed(where: string): void {
  const page = ask();
  assert.equal(page.cancelled, true, `${where}: webRequest.onBeforeRequest must cancel`);
  assert.deepEqual(page.info, BLACKHOLE_PROXY,
    `${where}: proxy.onRequest must answer the dead end (not the proxy, not direct)`);
  // Browser-initiated traffic never reaches the blocking listener at all.
  assert.deepEqual(mock.onProxyRequest!(browserRequest()), BLACKHOLE_PROXY,
    `${where}: browser-initiated traffic must not escape`);
  assert.equal(mod.wouldCancel(), true, `${where}: the shared routing decision must be "cancel"`);
  assert.notEqual(mod.getState().health, "healthy", `${where}: health must not read healthy`);
}

/** Assert the proven proxy path is open on BOTH registered callbacks. */
function assertProxied(where: string): void {
  const page = ask();
  assert.equal(page.cancelled, false, `${where}: a proven path must not be cancelled`);
  assert.equal(page.info.type, "socks", `${where}: traffic must route through the proxy`);
  assert.equal(page.info.port, 9050, `${where}: through the CURRENT endpoint`);
  assert.equal(page.info.proxyDNS, true, `${where}: with remote DNS`);
}

/** Drain enough turns for queued work to settle. */
async function settle(n = 12): Promise<void> {
  for (let i = 0; i < n; i++) await tick();
}

async function waitForGated(n: number): Promise<void> {
  for (let i = 0; i < 50 && mock.gatedSets.length < n; i++) await tick();
}

test("restart round-trip: a persisted 'healthy' never re-opens routing on its own", async () => {
  mod = await import("../src/background.js");
  await settle();
  assert.ok(mock.onBeforeRequest && mock.onProxyRequest, "both routing callbacks are registered");
  assert.ok(mock.onWebRtcChange, "the WebRTC drift listener is registered");
  assert.equal(mod.getState().connectionChoice, "proxy", "the returning proxy choice is loaded");
  assert.equal(mock.fetched.length, 1, "boot re-proves the path with a fresh probe");
  assertClosed("boot with a persisted 'healthy' and an unfinished probe");
});

test("a fresh successful probe of the CURRENT path opens routing", async () => {
  mock.gateFetch = false;
  mock.gatedFetches.shift()!.resolve();
  await settle();
  assertProxied("after a verified, proven current-epoch probe");
});

test("OB6-04: a WebRTC drift revokes SYNCHRONOUSLY even with an unrelated write held open", async () => {
  // An unrelated durable write (a user preference) is issued and never settles.
  mock.gateSets = true;
  mock.gatedSets = [];
  const held = mod.handleMessage({ cmd: "setKillSwitch", killSwitch: true });
  try {
    await waitForGated(1);
    assert.equal(mock.gatedSets.length, 1, "an unrelated durable write is in flight and held open");
    assertProxied("before the drift");

    // The competing controller re-enables peer connections. Fire the REAL
    // registered onChange callback.
    mock.webrtcEffective = true;
    mock.onWebRtcChange!({ value: true, levelOfControl: "controlled_by_other_extensions" });

    // NO awaits: revocation must have happened in the same synchronous turn,
    // BEFORE any storage round-trip. This is the reproduced defect.
    assert.equal(mod.wouldCancel(), true,
      "drift did not revoke: wouldCancel still false while a write was held (OB6-04)");
    assert.equal(mod.getState().webRtcControlFailed, true,
      "drift did not revoke: webRtcControlFailed still false while a write was held (OB6-04)");
    assert.notEqual(mod.getState().health, "healthy",
      "drift did not invalidate health: still 'healthy' while a write was held (OB6-04)");
    assert.equal(mock.onBeforeRequest!(pageRequest()).cancel, true,
      "the blocking listener still allowed traffic after an observed WebRTC drift (OB6-04)");
    assert.deepEqual(mock.onProxyRequest!(pageRequest()), BLACKHOLE_PROXY,
      "proxy.onRequest still routed traffic after an observed WebRTC drift (OB6-04)");
    assert.equal(mock.gatedSets.length, 1, "the serialized durable owner is preserved (still one write)");

    // Releasing the held write must not re-open anything. Stop gating FIRST:
    // the revocation's own durable mirror is queued behind this write, and it
    // must be allowed to land, otherwise `held` can never resolve.
    mock.gateSets = false;
    mock.gatedSets.shift()!.resolve();
    await settle();
    await held;
    assertClosed("after the held write finally lands");
  } finally {
    drainGates(mock);
    await held.catch(() => undefined);
  }
});

test("re-opening requires a SUCCESSFUL verification of the CURRENT configuration", async () => {
  // Storage is healthy again and the probe still succeeds, but WebRTC is still
  // drifted: routing must stay closed no matter how many probes run.
  await mod.handleMessage({ cmd: "probeNow" });
  await settle();
  assertClosed("probe succeeds but WebRTC enforcement is still unverified");

  // Repair the effective value; the next verification is for the current epoch.
  mock.webrtcEffective = false;
  await mod.handleMessage({ cmd: "probeNow" });
  await settle();
  assertProxied("after a verified current-epoch enforcement + successful probe");
});

test("OB6-04: a WebRTC API failure revokes SYNCHRONOUSLY with a write held open", async () => {
  mock.gateSets = true;
  mock.gatedSets = [];
  const held = mod.handleMessage({ cmd: "setKillSwitch", killSwitch: true });
  try {
    await waitForGated(1);
    assertProxied("before the API failure");

    // The privacy API disappears / refuses: enforcement can no longer be verified.
    mock.webrtcApiError = new Error("no such API");
    // Not awaited: its persistence would queue behind the held write. Revocation
    // must not depend on that.
    void mod.handleMessage({ cmd: "probeNow" });
    await settle();

    assertClosed("unverifiable WebRTC enforcement while a write is held");
    assert.equal(mock.gatedSets.length, 1, "the serialized durable owner is preserved");
    mock.gateSets = false;
    mock.gatedSets.shift()!.resolve();
    await settle();
    await held;
    assertClosed("after the held write lands");
  } finally {
    drainGates(mock);
    await held.catch(() => undefined);
  }

  // Recover.
  mock.webrtcApiError = null;
  await mod.handleMessage({ cmd: "probeNow" });
  await settle();
  assertProxied("after the API recovers and a current-epoch verification succeeds");
});

test("a storage failure while persisting the revocation still closes routing", async () => {
  mock.failNextSet = new Error("QuotaExceededError");
  mock.webrtcEffective = true;
  mock.onWebRtcChange!({ value: true, levelOfControl: "controlled_by_other_extensions" });
  assert.equal(mod.wouldCancel(), true, "revocation is in-memory and cannot depend on storage");
  await settle();
  assertClosed("revocation whose durable mirror failed to write");

  mock.failNextSet = null;
  mock.webrtcEffective = false;
  await mod.handleMessage({ cmd: "probeNow" });
  await settle();
  assertProxied("after recovery");
});

test("health degradation from consecutive probe failures closes both callbacks", async () => {
  mock.fetchOk = false;
  await mod.handleMessage({ cmd: "probeNow" });
  await settle();
  assertClosed("first probe failure (degraded)");
  await mod.handleMessage({ cmd: "probeNow" });
  await settle();
  assert.equal(mod.getState().health, "failing", "two consecutive failures escalate to failing");
  assertClosed("second probe failure (failing)");

  mock.fetchOk = true;
  await mod.handleMessage({ cmd: "probeNow" });
  await settle();
  assertProxied("after the path recovers");
});

test("an OBSOLETE successful probe can never certify a NEW configuration", async () => {
  // Start a probe of proxy A and hold its fetch open.
  mock.gateFetch = true;
  const fetchedBefore = mock.fetched.length;
  void mod.handleMessage({ cmd: "probeNow" });
  for (let i = 0; i < 20 && mock.gatedFetches.length === 0; i++) await tick();
  assert.equal(mock.fetched.length, fetchedBefore + 1, "a probe of the current path is in flight");

  // Reconfigure to proxy B (no check URL => it can never be self-certified).
  const res = await mod.handleMessage({ cmd: "setProxy", proxy: PROXY_B, proxyEnabled: true });
  assert.equal(res.ok, true, "the new configuration is committed");
  assertClosed("immediately after a configuration change");

  // A's probe now completes SUCCESSFULLY, late.
  mock.gateFetch = false;
  mock.gatedFetches.shift()!.resolve();
  await settle(20);
  drainGates(mock);

  assert.notEqual(mod.getState().health, "healthy",
    "a probe of the PREVIOUS proxy certified the newly configured one (OB6-04)");
  assertClosed("after an obsolete successful probe landed");
});
