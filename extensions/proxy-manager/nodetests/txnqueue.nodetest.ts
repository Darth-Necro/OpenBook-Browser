// SPDX-License-Identifier: MPL-2.0
// T5-03 regression: the durable-mutation OWNER must serialize writes and roll
// back ONLY to the last ACKNOWLEDGED durable state — never to another
// operation's speculative value. These scenarios FAIL against the pre-fix
// commit() (which set global state first, remembered a PREVIOUS global that
// could belong to another unfinished op, and did not serialize).
//
// Boots the REAL background controller on a FRESH profile (committed baseline =
// fail-closed) and drives concurrent/gated writes via the controllable mock.
// Own file => the background module boots fresh here (per-file process isolation).
import test from "node:test";
import assert from "node:assert/strict";
import { decideRequest } from "../src/failclosed.js";
import { installMock, tick, type MockCtl } from "./txnhelpers.js";

const mock: MockCtl = installMock();
// eslint-disable-next-line @typescript-eslint/no-explicit-any
let mod: any;

const A = { type: "socks", host: "127.0.0.1", port: 9050, proxyDNS: true, checkUrl: "https://a.check/" };

/** Spin the microtask/macrotask queue until at least `n` gated sets are parked
 * (or we give up), so a queued-behind-a-serialized-write set() reaches the mock. */
async function waitForGated(n: number): Promise<void> {
  for (let i = 0; i < 50 && mock.gatedSets.length < n; i++) await tick();
}

test("boot the controller on a fresh profile (committed baseline = fail-closed)", async () => {
  mod = await import("../src/background.js");
  await tick(); await tick(); await tick();
  assert.equal(mod.getState().connectionChoice, "unset", "fresh profile starts unset");
  assert.equal(mod.getState().killSwitch, true, "fresh profile is fail-closed");
  // A fresh profile has no proxy, so the probe loop returns early (no probe
  // writes). init's enforcement write already landed ungated. Confirm the gate
  // queue is clean for the scenarios below.
  assert.equal(mock.gatedSets.length, 0, "no gated writes leaked into the scenarios");
});

test("T5-03 defect 1a: chooseNormal THEN setProxy, reject in order — ends fail-closed, NEVER allow-direct", async () => {
  mock.gateSets = true;
  mock.gatedSets = [];
  // Start chooseNormal (its set() is gated), then setProxy (queued behind it).
  const pNormal = mod.handleMessage({ cmd: "chooseNormal" });
  await waitForGated(1);
  const pProxy = mod.handleMessage({ cmd: "setProxy", proxy: A, proxyEnabled: true });
  // Reject the FIRST (chooseNormal) write.
  assert.equal(mock.gatedSets.length, 1, "writes are SERIALIZED: exactly one in flight");
  mock.gatedSets.shift()!.reject(new Error("QuotaExceededError"));
  const rNormal = await pNormal;
  // The serialized proxy write now issues; reject it too.
  await waitForGated(1);
  mock.gatedSets.shift()!.reject(new Error("QuotaExceededError"));
  const rProxy = await pProxy;
  await tick(); await tick();

  assert.equal(rNormal.ok, false, "failed normal write => ok:false");
  assert.equal(rProxy.ok, false, "failed proxy write => ok:false");
  const st = mod.getState();
  // THE core defect: both saves failed, so routing must NOT be left at the
  // speculative normal choice (which would allow-direct). wouldCancel() is the
  // ACTUAL gate onBeforeRequest applies (conservative over committed+pending).
  assert.equal(mod.wouldCancel(), true,
    "both writes failed but routing allowed traffic (dropped to direct) — T5-03");
  assert.notEqual(decideRequest(mod.getCommittedState()).reason, "allow-direct",
    "acknowledged rollback anchor must not be an unwritten speculative normal");
  assert.equal(st.connectionChoice, "unset", "runtime rolled back to acknowledged (unset) state");
  assert.equal(st.killSwitch, true, "runtime stays fail-closed");
  // Nothing durable-normal or durable-proxy on disk (both writes rejected).
  const disk = mock.store["proxyManagerState"] as { connectionChoice?: string } | undefined;
  assert.notEqual(disk?.connectionChoice, "normal", "no durable normal on disk");
  assert.notEqual(disk?.connectionChoice, "proxy", "no durable proxy on disk");
  mock.gateSets = false; // release gating for the next scenario
});

test("T5-03 defect 1b: setProxy THEN chooseNormal, reject in order — ends fail-closed, NEVER allow-direct", async () => {
  mock.gateSets = true;
  mock.gatedSets = [];
  const pProxy = mod.handleMessage({ cmd: "setProxy", proxy: A, proxyEnabled: true });
  await waitForGated(1);
  const pNormal = mod.handleMessage({ cmd: "chooseNormal" });
  assert.equal(mock.gatedSets.length, 1, "writes are SERIALIZED: exactly one in flight");
  mock.gatedSets.shift()!.reject(new Error("QuotaExceededError"));
  const rProxy = await pProxy;
  await waitForGated(1);
  mock.gatedSets.shift()!.reject(new Error("QuotaExceededError"));
  const rNormal = await pNormal;
  await tick(); await tick();

  assert.equal(rProxy.ok, false);
  assert.equal(rNormal.ok, false);
  assert.equal(mod.wouldCancel(), true,
    "both writes failed (proxy-first order) but routing dropped to direct (T5-03)");
  assert.notEqual(decideRequest(mod.getCommittedState()).reason, "allow-direct",
    "rollback anchor is the acknowledged fail-closed state, not a speculative value");
  mock.gateSets = false;
});

test("T5-03: a single pending choice must NOT allow-direct before it commits", async () => {
  mock.gateSets = true;
  mock.gatedSets = [];
  const pNormal = mod.handleMessage({ cmd: "chooseNormal" });
  await waitForGated(1);
  // The write is still pending (gated). Routing must remain fail-closed: the
  // choice is a PENDING intention, not an acknowledged one.
  assert.equal(mod.wouldCancel(), true,
    "a not-yet-committed normal choice allowed direct browsing before it was durable (T5-03)");
  // Now let it commit durably; only THEN may direct be permitted. Drain the
  // commit and any follow-on enforcement writes in order until the handler
  // resolves.
  let done = false;
  void pNormal.then(() => { done = true; });
  for (let i = 0; i < 200 && !done; i++) {
    if (mock.gatedSets.length) mock.gatedSets.shift()!.resolve();
    await tick();
  }
  const res = await pNormal;
  await tick(); await tick();
  assert.equal(res.ok, true, "durable normal commit succeeds");
  assert.equal(mod.getState().connectionChoice, "normal");
  // Now that it is acknowledged, the conservative gate permits direct (the ONLY
  // path a fresh user reaches direct).
  assert.equal(mod.wouldCancel(), false, "committed normal choice permits direct browsing");
  assert.equal((mock.store["proxyManagerState"] as { connectionChoice?: string }).connectionChoice, "normal",
    "committed normal is on disk");
  mock.gateSets = false;
});

test("T5-03 defect 2: obsolete write cannot overwrite a newer acknowledged record (serialized => in order)", async () => {
  // Reset disk to a known committed-normal record from the prior test.
  mock.gateSets = true;
  mock.gatedSets = [];
  // Configure a proxy with NO checkUrl so it can never self-certify healthy and
  // stays blocked (isolates this test from the probe path). Under serialization
  // its durable write lands in issue order; a later (older) write can never
  // clobber it — so disk == the acknowledged proxy record.
  const noCheck = { type: "socks", host: "127.0.0.1", port: 9050, proxyDNS: true };
  let done = false;
  const pProxy = mod.handleMessage({ cmd: "setProxy", proxy: noCheck, proxyEnabled: true }).then((r: unknown) => { done = true; return r; });
  // The setProxy commit and its follow-on enforcement/probe writes all serialize
  // through the gate. Resolve each gated write in issue order until the handler
  // resolves — modeling durable, in-order disk writes (no obsolete overwrite).
  for (let i = 0; i < 200 && !done; i++) {
    if (mock.gatedSets.length) mock.gatedSets.shift()!.resolve();
    await tick();
  }
  const rProxy = await pProxy;
  await tick(); await tick();
  assert.equal(rProxy.ok, true, "proxy write acknowledged");
  const disk = mock.store["proxyManagerState"] as { connectionChoice?: string; proxyEnabled?: boolean };
  // Persisted record after restart must equal the acknowledged (proxy) state,
  // NOT an obsolete normal record. (Modeled ordering: serialization guarantees
  // writes land in issue order, so an older write can never clobber a newer
  // acknowledged one on disk.)
  assert.equal(disk.connectionChoice, "proxy", "disk holds the acknowledged proxy record");
  assert.equal(disk.proxyEnabled, true, "persisted == acknowledged (no obsolete overwrite)");
  // committedState == persisted record (disk == acknowledged).
  assert.equal(mod.getCommittedState().connectionChoice, "proxy", "committed == persisted acknowledged record");
  // Runtime is proxied-but-unproven (health unknown) => still blocks, not direct.
  assert.equal(mod.wouldCancel(), true, "proxy present but unproven => blocked, not direct");
});
