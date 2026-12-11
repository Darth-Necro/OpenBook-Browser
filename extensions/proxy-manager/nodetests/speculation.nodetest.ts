// SPDX-License-Identifier: MPL-2.0
// Stream A2 / N01 + N02. A transition that RELAXES protection (healthy proxy A ->
// normal) must keep the previously authorized route until its durable write is
// acknowledged, and a probe must certify only the exact configuration it
// measured. Every scenario drives the production entry points (handleMessage and
// the two registered request callbacks) and observes persisted bytes, committed
// and live state, the effective WebRTC value, the measured endpoint and the
// selected route together. The WebRTC mock changes its effective value when set()
// succeeds, so a certification that ignored the real value would be caught.
import test from "node:test";
import assert from "node:assert/strict";
import { drainGates } from "./txnhelpers.js";
import { mockWithWebrtc, settle, routeOf, leaksDirect, probeOnlyOk, P, P2 } from "./statehelpers.js";

const { mock, wr } = mockWithWebrtc();
// eslint-disable-next-line @typescript-eslint/no-explicit-any
let mod: any;
const A = `socks://${P.host}:${P.port}`;
const BLACKHOLE = "socks://127.0.0.1:9";

async function certifyA(): Promise<void> {
  probeOnlyOk(mock, [P.checkUrl, P2.checkUrl]);
  assert.equal((await mod.handleMessage({ cmd: "setProxy", proxy: P, proxyEnabled: true })).ok, true);
  await settle();
  await mod.handleMessage({ cmd: "probeNow" });
  await settle();
  assert.equal(mod.wouldCancel(), false, "precondition: A is certified");
  assert.equal(routeOf(mock).proxy, A);
  assert.equal(wr.value, false, "precondition: WebRTC disabled while proxied");
}

test("boot + onboarding choice + certify A", async () => {
  mod = await import("../src/background.js");
  await settle();
  assert.equal((await mod.handleMessage({ cmd: "chooseNormal" })).ok, true);
  await certifyA();
});

test("2: healthy A -> held normal write: no direct route while pending; rejected write restores A and controls", async () => {
  mock.gateSets = true;
  try {
    const persistedBefore = JSON.stringify(mock.store["proxyManagerState"]);
    const choosing = mod.handleMessage({ cmd: "chooseNormal" });
    await settle();
    assert.equal(mock.gatedSets.length, 1, "the normal write is held");
    assert.equal(mod.getCommittedState().proxyEnabled, true, "committed is still A");
    assert.equal(leaksDirect(mock), false, "pending normal must not authorize direct while the write is unacknowledged");
    assert.ok([A, BLACKHOLE].includes(routeOf(mock).proxy), `route is the retained A or a block, got ${routeOf(mock).proxy}`);
    assert.equal(wr.value, false, "WebRTC is not relaxed by a pending relaxation");
    mock.gatedSets.splice(0).forEach((g) => g.reject(new Error("disk full")));
    mock.gateSets = false;
    const r = await choosing;
    await settle();
    assert.equal(r.ok, false);
    assert.equal(r.error, "storage-write-failed");
    assert.equal(JSON.stringify(mock.store["proxyManagerState"]), persistedBefore, "persisted bytes unchanged");
    assert.equal(mod.getState().proxyEnabled, true);
    assert.equal(mod.getState().connectionChoice, "proxy");
    assert.equal(wr.value, false, "effective WebRTC still disabled after rollback");
    assert.equal(leaksDirect(mock), false);
    // Re-prove if the implementation revoked; A must end up routed through itself, never direct.
    await mod.handleMessage({ cmd: "probeNow" });
    await settle();
    assert.equal(routeOf(mock).proxy, A);
    assert.equal(mod.wouldCancel(), false);
  } finally { drainGates(mock); }
});

test("2b: an acknowledged normal write opens direct and only then relaxes WebRTC", async () => {
  const r = await mod.handleMessage({ cmd: "chooseNormal" });
  await settle();
  assert.equal(r.ok, true);
  assert.equal(routeOf(mock).proxy, "direct");
  assert.equal(wr.value, true, "WebRTC relaxed after the acknowledged relaxation");
  assert.equal(mod.getCommittedState().connectionChoice, "normal");
});

test("3: probe finishing during a held normal write, then a rejected write: no certification of the speculative state", async () => {
  await certifyA2();
  mock.gateFetch = true;
  const probing = mod.handleMessage({ cmd: "probeNow" }); // held A probe
  await settle();
  mock.gateSets = true;
  try {
    const choosing = mod.handleMessage({ cmd: "chooseNormal" });
    await settle();
    mock.gateFetch = false;
    mock.gatedFetches.splice(0).forEach((f) => f.resolve()); // probe of A finishes DURING speculation
    await settle();
    assert.equal(leaksDirect(mock), false, "no direct route during speculation");
    assert.equal(wr.value, false, "a probe finishing during speculation must not relax WebRTC");
    mock.gatedSets.splice(0).forEach((g) => g.reject(new Error("disk full")));
    mock.gateSets = false;
    const r = await choosing;
    await probing;
    await settle();
    assert.equal(r.ok, false);
    assert.equal(mod.getState().connectionChoice, "proxy", "restored A");
    assert.equal(wr.value, false, "effective WebRTC value is the strict one");
    assert.equal(wr.sets[wr.sets.length - 1], false);
    assert.equal(leaksDirect(mock), false);
    // Whatever the route says, it must be backed by a real verified value:
    if (routeOf(mock).proxy === A) assert.equal(wr.value, false);
  } finally { drainGates(mock); }
});

async function certifyA2(): Promise<void> {
  // After test 2b the profile is normal; go back to a certified A.
  await certifyA();
}

test("4: healthy A, unrelated write held, B queued, probe of A, writes released: B needs its OWN proof", async () => {
  // Only A answers; B's check URL is dead, so a certification that survives onto B is a false certification.
  probeOnlyOk(mock, [P.checkUrl]);
  await mod.handleMessage({ cmd: "probeNow" });
  await settle();
  assert.equal(routeOf(mock).proxy, A);
  mock.gateSets = true;
  try {
    const ks = mod.handleMessage({ cmd: "setKillSwitch", killSwitch: false }); // unrelated write, held
    await settle();
    const setB = mod.handleMessage({ cmd: "setProxy", proxy: P2, proxyEnabled: true }); // queued behind it
    await settle();
    const probeA = mod.handleMessage({ cmd: "probeNow" }); // A is still the installed config: probe measures A
    await settle();
    assert.ok(mock.fetched.some((u) => u.startsWith(P.checkUrl)), "A was actually probed while installed");
    // B's own probe is held, so the window between B's installation and B's proof is observable.
    mock.gateFetch = true;
    for (let i = 0; i < 6; i++) {
      mock.gatedSets.splice(0).forEach((g) => g.resolve());
      await settle();
    }
    mock.gateSets = false;
    await Promise.all([ks, setB, probeA]);
    await settle();
    assert.equal(mod.getState().proxy.host, P2.host, "B is installed");
    assert.notEqual(routeOf(mock).proxy, `socks://${P2.host}:${P2.port}`, "B must not route before its OWN probe lands");
    assert.equal(mod.wouldCancel(), true, "B is not yet proven");
    mock.gateFetch = false;
    mock.gatedFetches.splice(0).forEach((f) => f.resolve());
    await settle();
    assert.equal(mod.getState().proxy.host, P2.host, "B is installed");
    assert.equal(mod.getCommittedState().proxy.host, P2.host);
    // B's own probe fails (dead URL): B must NOT be open, whatever A proved earlier.
    assert.notEqual(routeOf(mock).proxy, `socks://${P2.host}:${P2.port}`, "B must not route on A's proof");
    assert.equal(mod.wouldCancel(), true, "B has no proof of its own");
    assert.notEqual(mod.getState().health, "healthy", "A's probe must not mark B healthy");
    const persisted = mock.store["proxyManagerState"] as { health?: string };
    assert.notEqual(persisted.health, "healthy", "a persisted healthy bit for B would be a lie");
  } finally { drainGates(mock); }
});
