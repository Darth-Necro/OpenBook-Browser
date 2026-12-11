// SPDX-License-Identifier: MPL-2.0
// Track C / proxy F1 (WebRTC) + F5 (probe certifying the wrong config): a failed
// or rolled-back write must never leave WebRTC enabled over a protected route,
// and a probe aimed at a pending config must never certify the restored one.
import test from "node:test";
import assert from "node:assert/strict";
import { mockWithWebrtc, settle, P, P2, page } from "./statehelpers.js";

const { mock, wr } = mockWithWebrtc();
// eslint-disable-next-line @typescript-eslint/no-explicit-any
let mod: any;

test("boot + certify proxy A", async () => {
  mod = await import("../src/background.js");
  await settle();
  assert.equal((await mod.handleMessage({ cmd: "setProxy", proxy: P, proxyEnabled: true })).ok, true);
  await settle();
  await mod.handleMessage({ cmd: "probeNow" });
  await settle();
  assert.equal(mod.wouldCancel(), false, "A is certified and routes");
  assert.equal(wr.value, false, "WebRTC is disabled while proxied");
});

test("F1: a failed chooseNormal write must not leave WebRTC enabled over the proxied route", async () => {
  mock.gateFetch = true;
  const probing = mod.handleMessage({ cmd: "probeNow" });
  await settle();
  mock.gateSets = true;
  const choosing = mod.handleMessage({ cmd: "chooseNormal" }); // pending, unacknowledged normal
  await settle();
  // The in-flight probe resumes and re-verifies WebRTC while the speculative state is live.
  mock.gateFetch = false;
  mock.gatedFetches.splice(0).forEach((f) => f.resolve());
  await settle();
  assert.equal(wr.value, false, "a pending gate-opening choice must not relax WebRTC");
  mock.gatedSets.splice(0).forEach((g) => g.reject(new Error("disk full")));
  mock.gateSets = false;
  const r = await choosing;
  await probing;
  await settle();
  assert.equal(r.ok, false);
  assert.equal(mod.getState().proxyEnabled, true, "rolled back to the acknowledged proxy state");
  assert.equal(wr.value, false, "after the rollback WebRTC is still (re)asserted disabled");
  assert.equal(wr.sets[wr.sets.length - 1], false, "the last policy applied is the strict one");
});

test("F5: a probe aimed at a pending proxy B must not certify A after setProxy(B) fails", async () => {
  // A's checkUrl is dead; B's endpoint answers. Only B's URL is reachable.
  (globalThis as unknown as { fetch: unknown }).fetch = async (url: string) => {
    mock.fetched.push(url);
    if (mock.gateFetch) await new Promise<void>((res) => { mock.gatedFetches.push({ url, resolve: res }); });
    return { ok: url.startsWith(P2.checkUrl) };
  };
  // Drive A to failing so it is not certified.
  await mod.handleMessage({ cmd: "probeNow" });
  await settle();
  await mod.handleMessage({ cmd: "probeNow" });
  await settle();
  assert.equal(mod.wouldCancel(), true, "A is failing");
  mock.gateSets = true;
  const setB = mod.handleMessage({ cmd: "setProxy", proxy: P2, proxyEnabled: true });
  await settle();
  const probe = mod.handleMessage({ cmd: "probeNow" }); // probes B (pending) through B
  await settle();
  mock.gatedSets.splice(0).forEach((g) => g.reject(new Error("disk full")));
  mock.gateSets = false;
  const r = await setB;
  await probe;
  await settle();
  assert.equal(r.ok, false);
  assert.equal(mod.getState().proxy.host, P.host, "A is the active config again");
  assert.notEqual(mod.getState().health, "healthy", "B's probe result must not mark A healthy");
  assert.equal(mod.wouldCancel(), true, "A was never proven: traffic stays blocked");
  assert.notEqual(mock.onBeforeRequest!(page).cancel, false);
});
