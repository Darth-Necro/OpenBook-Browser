// SPDX-License-Identifier: MPL-2.0
// Stream A3: regressions for mutations that survived the earlier suite (review
// pass 1, M4 M5 M6 M14 M15). Each test drives the production message handlers
// and registered request callbacks on the faithful fake and pins ONE guard:
//   M4  post-enforcement "still the installed config" recheck
//   M5  reducer identity check when a probe result is PERSISTED
//   M6  pre-enforcement recheck (an obsolete result must not even run an apply)
//   M14 committed-route proof required by the routing decision
//   M15 the WebRTC verification must be of the policy required NOW
import test from "node:test";
import assert from "node:assert/strict";
import { faithfulBrowser, holdPeerSets } from "./faithful.js";
import { tick, settle, routeOf, P, P2 } from "./statehelpers.js";
import { drainGates } from "./txnhelpers.js";

const B_NOCHECK = { type: "socks" as const, host: "10.0.0.2", port: 1080, proxyDNS: true }; // no checkUrl: B can never self-certify

let boots = 0;
type Env = { mod: any; mock: ReturnType<typeof faithfulBrowser>["mock"]; fw: ReturnType<typeof faithfulBrowser>["fw"]; fetches: Array<{ url: string; resolve(ok: boolean): void }>; plan: { mode: "ok" | "hold" | "fail"; ignoreAbort: boolean } }; // eslint-disable-line @typescript-eslint/no-explicit-any
async function boot(): Promise<Env> {
  const { mock, fw } = faithfulBrowser();
  const fetches: Env["fetches"] = [];
  const plan: Env["plan"] = { mode: "ok", ignoreAbort: false };
  (globalThis as any).fetch = (url: string, init?: { signal?: AbortSignal }) => new Promise((res, rej) => { // eslint-disable-line @typescript-eslint/no-explicit-any
    mock.fetched.push(url);
    const known = url.startsWith(P.checkUrl) || url.startsWith(P2.checkUrl);
    if (plan.mode === "hold") {
      if (!plan.ignoreAbort) init?.signal?.addEventListener("abort", () => rej(new Error("AbortError")));
      fetches.push({ url, resolve: (ok) => res({ ok }) });
    } else {
      res({ ok: plan.mode === "ok" && known });
    }
  });
  const mod: any = await import(`../src/background.ts?cert=${++boots}`); // eslint-disable-line @typescript-eslint/no-explicit-any
  await settle();
  return { mod, mock, fw, fetches, plan };
}
const flush = async (): Promise<void> => { for (let i = 0; i < 60; i++) await tick(); };
const debugOf = async (mod: any): Promise<any> => (await mod.handleMessage({ cmd: "getState" })).debug; // eslint-disable-line @typescript-eslint/no-explicit-any

async function certified(): Promise<Env> {
  const env = await boot();
  assert.equal((await env.mod.handleMessage({ cmd: "setProxy", proxy: P, proxyEnabled: true })).ok, true);
  await flush();
  await env.mod.handleMessage({ cmd: "probeNow" });
  await flush();
  assert.equal(routeOf(env.mock).cancel, false, "precondition: certified and routing");
  return env;
}

test("M4: a probe of A that resumes after B was installed certifies nothing (path proof stays empty)", async () => {
  const { mod, mock } = await certified();
  const peer = holdPeerSets();
  try {
    const pr = mod.handleMessage({ cmd: "probeNow" }); // A: fetch ok, parked in the enforcement apply
    await flush();
    assert.equal(peer.held(), 1);
    const setB = mod.handleMessage({ cmd: "setProxy", proxy: B_NOCHECK, proxyEnabled: true }); // B installs (no held storage)
    await flush();
    assert.equal(mod.getState().proxy.host, B_NOCHECK.host);
    peer.release();
    await Promise.all([pr, setB]);
    await flush();
    const dbg = await debugOf(mod);
    assert.equal(dbg.pathProven, false, "A's measurement must not certify B");
    assert.equal(routeOf(mock).cancel, true, "B has no proof of its own");
    assert.equal(dbg.safetyReason, "probe-obsolete");
  } finally {
    peer.release();
    drainGates(mock);
  }
});

test("M6: an obsolete probe result (B installed before it arrived) does not even run an enforcement apply", async () => {
  const { mod, mock, fetches, plan } = await certified();
  plan.mode = "hold";
  plan.ignoreAbort = true; // the response had already arrived: the abort cannot stop it
  const pr = mod.handleMessage({ cmd: "probeNow" });
  await flush();
  assert.equal(fetches.length, 1);
  assert.equal((await mod.handleMessage({ cmd: "setProxy", proxy: B_NOCHECK, proxyEnabled: true })).ok, true);
  await flush();
  const before = (await debugOf(mod)).applyCount;
  fetches[0]!.resolve(true);
  await pr;
  await flush();
  const after = await debugOf(mod);
  assert.equal(after.applyCount, before, "an obsolete result must not trigger an apply");
  assert.equal(after.pathProven, false);
  assert.equal(routeOf(mock).cancel, true);
});

test("M5: a probe FAILURE of A whose health write is queued behind B's commit is not counted against B", async () => {
  const { mod, mock, plan } = await certified();
  const peer = holdPeerSets();
  try {
    plan.mode = "fail";
    const pr = mod.handleMessage({ cmd: "probeNow" }); // A's probe FAILS, then parks in the enforcement apply
    await flush();
    assert.equal(peer.held(), 1);
    plan.mode = "ok";
    mock.gateSets = true;
    const w = mod.handleMessage({ cmd: "setKillSwitch", killSwitch: true }); // a write ahead of B, held
    await flush();
    const setB = mod.handleMessage({ cmd: "setProxy", proxy: B_NOCHECK, proxyEnabled: true }); // queued behind it
    await flush();
    peer.release(); // A's probe resumes still "installed" (B has not committed): its health write queues AFTER B's commit
    await flush();
    for (let i = 0; i < 12 && (mock.gatedSets.length > 0 || i < 3); i++) {
      mock.gatedSets.splice(0).forEach((g) => g.resolve());
      await flush();
    }
    mock.gateSets = false;
    await Promise.all([w, setB, pr]);
    await flush();
    assert.equal(mod.getState().proxy.host, B_NOCHECK.host);
    assert.equal(mod.getState().consecutiveFailures, 0, "A's failure is not attributed to B");
    assert.equal((mock.store as any).proxyManagerState.consecutiveFailures, 0, "nor persisted against B"); // eslint-disable-line @typescript-eslint/no-explicit-any
    assert.equal((mock.store as any).proxyManagerState.proxy.host, B_NOCHECK.host); // eslint-disable-line @typescript-eslint/no-explicit-any
  } finally {
    peer.release();
    drainGates(mock);
  }
});

test("M14: a dropped path proof of the ACKNOWLEDGED route keeps routing closed while a relaxing write is pending", async () => {
  const { mod, mock, fw } = await certified();
  mock.gateSets = true;
  try {
    const choose = mod.handleMessage({ cmd: "chooseNormal" }); // write held: committed stays proxy A
    await flush();
    assert.equal(mod.getState().connectionChoice, "normal", "live intention is normal (pending)");
    // A competing controller drifts WebRTC: safety is revoked (the PATH proof is dropped
    // too; probes do not run while a different config is pending), then WebRTC is
    // re-asserted and re-verified.
    fw.peerValue = true;
    mock.onWebRtcChange!({ value: true, levelOfControl: "controlled_by_this_extension" });
    await flush();
    const dbg = await debugOf(mod);
    assert.equal(fw.peerValue, false, "WebRTC re-asserted");
    assert.equal(dbg.verifiedKey, "pc-off/disable_non_proxied_udp", "and verified again");
    assert.equal(dbg.pathProven, false, "the route proof was dropped and cannot be re-measured while pending");
    assert.equal(routeOf(mock).cancel, true, "the acknowledged route (proxy A) must not carry traffic without a proof");
    void choose;
  } finally {
    drainGates(mock);
    await flush();
  }
});

test("M15: a path proof made on a SUPERSEDED enforcement turn must not open routing while the WebRTC verification is of an older policy", async () => {
  const { mod, mock, fw } = await boot();
  assert.equal((await mod.handleMessage({ cmd: "chooseNormal" })).ok, true); // verified relaxed: pc-on
  await flush();
  assert.equal((await debugOf(mod)).verifiedKey, "pc-on/default");
  const h1 = holdPeerSets();
  const held: Array<{ release(): void }> = [h1];
  try {
    // setProxy(A) commits; its strict apply (e1) is in flight and held.
    const setA = mod.handleMessage({ cmd: "setProxy", proxy: P, proxyEnabled: true });
    await flush();
    assert.equal(h1.held(), 1);
    void mod.enforcement.request(); // e3: supersedes e1 (queued behind it)
    const h2 = holdPeerSets();
    held.push(h2);
    h1.release();
    await flush();
    // e1's result was discarded (superseded); setProxy continued and started its own
    // probe of A, whose enforcement request (e4) waits behind e3, which is held in h2.
    assert.equal(h2.held(), 1, "e3's apply is in flight");
    const h3 = holdPeerSets();
    held.push(h3);
    void mod.enforcement.request(); // e5: supersedes e4 before its turn starts
    h2.release(); // e3 discarded; e4's turn returns WITHOUT applying or writing; the probe resumes
    await flush();
    const dbg = await debugOf(mod);
    assert.equal(h3.held(), 1, "e5 (the newest apply) is still in flight");
    assert.equal(dbg.pathProven, true, "the probe of A did certify the PATH on the superseded turn");
    assert.equal(dbg.verifiedKey, "pc-on/default", "the WebRTC verification is still the old, relaxed one");
    assert.equal(dbg.required, "pc-off/disable_non_proxied_udp");
    assert.notEqual(mod.getState().health, "healthy", "'healthy' is never recorded for a configuration the latch refuses to certify");
    assert.notEqual(mod.getCommittedState().health, "healthy", "nor persisted");
    assert.equal(routeOf(mock).cancel, true, "proven path but WebRTC not verified for the required policy: blocked");
    h3.release();
    await setA;
    await flush();
    assert.equal(fw.peerValue, false);
    assert.equal((await debugOf(mod)).verifiedKey, "pc-off/disable_non_proxied_udp");
    await mod.handleMessage({ cmd: "probeNow" }); // a fresh probe now certifies with a matching verification
    await flush();
    assert.equal(routeOf(mock).cancel, false, "once the strict apply is read back and re-probed, the path routes");
  } finally {
    held.forEach((h) => h.release());
    drainGates(mock);
  }
});
