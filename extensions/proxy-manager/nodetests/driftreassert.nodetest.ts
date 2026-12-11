// SPDX-License-Identifier: MPL-2.0
// Stream A3 / review finding P1 (+ weak regressions M2, M3, M10): the
// corrective WebRTC apply after a competing controller flipped
// peerConnectionEnabled must be issued WITHOUT waiting for a durable storage
// write. WebRTC bypasses webRequest, so "blocked" does not stop a leak: the
// effective value itself has to be restored. Built on the faithful fake
// (faithful.ts): async onChange after every set(), JSON-roundtrip storage,
// privacy values that change only when a set() succeeds, holdable writes.
import test from "node:test";
import assert from "node:assert/strict";
import { faithfulBrowser, holdPeerSets } from "./faithful.js";
import { tick, settle, routeOf, probeOnlyOk, P, P2 } from "./statehelpers.js";
import { drainGates } from "./txnhelpers.js";

let boots = 0;
async function boot(): Promise<{ mod: any; mock: ReturnType<typeof faithfulBrowser>["mock"]; fw: ReturnType<typeof faithfulBrowser>["fw"] }> { // eslint-disable-line @typescript-eslint/no-explicit-any
  const { mock, fw } = faithfulBrowser();
  probeOnlyOk(mock, [P.checkUrl, P2.checkUrl]);
  const mod: any = await import(`../src/background.ts?reassert=${++boots}`); // eslint-disable-line @typescript-eslint/no-explicit-any
  await settle();
  return { mod, mock, fw };
}
const flush = async (): Promise<void> => { for (let i = 0; i < 60; i++) await tick(); };

async function certifiedProxy(): Promise<ReturnType<typeof boot> extends Promise<infer T> ? T : never> {
  const env = await boot();
  assert.equal((await env.mod.handleMessage({ cmd: "setProxy", proxy: P, proxyEnabled: true })).ok, true);
  await flush();
  assert.equal(routeOf(env.mock).cancel, false, "precondition: certified and routing");
  assert.equal(env.fw.peerValue, false);
  return env;
}

test("P1: drift while an unrelated durable write is HELD is re-asserted without waiting for storage", async () => {
  const { mod, mock, fw } = await certifiedProxy();
  mock.gateSets = true;
  try {
    const held = mod.handleMessage({ cmd: "setKillSwitch", killSwitch: false }); // any held write
    await flush();
    assert.equal(mock.gatedSets.length >= 1, true, "a durable write is held");
    fw.peerValue = true; // a competing extension re-enables peer connections
    mock.onWebRtcChange!({ value: true, levelOfControl: "controlled_by_other_extensions" });
    assert.equal(routeOf(mock).cancel, true, "route latch closes in the same synchronous turn");
    await flush();
    assert.equal(fw.peerValue, false, "the corrective set(false) was issued while storage was still held");
    const st = await mod.handleMessage({ cmd: "getState" });
    assert.equal(st.webRtcVerified, true, "the re-asserted value was read back as verified, still without storage");
    void held;
  } finally {
    drainGates(mock);
    await flush();
  }
});

test("P1: a corrective apply is not queued behind an earlier verification's mirror write either", async () => {
  const { mod, mock, fw } = await certifiedProxy();
  mock.gateSets = true;
  try {
    // First drift: its mirror write (webRtcControlFailed) queues behind the hold.
    fw.peerValue = true;
    mock.onWebRtcChange!({ value: true, levelOfControl: "controlled_by_this_extension" });
    await flush();
    assert.equal(fw.peerValue, false, "first drift corrected with the mirror write still held");
    // Second drift while the first mirror write is STILL held: corrected again.
    fw.peerValue = true;
    mock.onWebRtcChange!({ value: true, levelOfControl: "controlled_by_this_extension" });
    await flush();
    assert.equal(fw.peerValue, false, "second drift corrected too (the chain does not wait for storage)");
    assert.equal(mod.getState().webRtcControlFailed, false, "in-memory truth: verified");
  } finally {
    // Let the held durable writes land (a slow disk, not a failing one).
    mock.gateSets = false;
    mock.gatedSets.splice(0).forEach((g) => g.resolve());
    await flush();
  }
  // Once storage works the durable mirror agrees with the verified in-memory truth.
  const st = await mod.handleMessage({ cmd: "getState" });
  assert.equal(st.webRtcVerified, true);
  assert.equal((mock.store as any).proxyManagerState.webRtcControlFailed, false, "durable mirror converged"); // eslint-disable-line @typescript-eslint/no-explicit-any
});

test("M3/M2: a rejected setProxy write restores the COMMITTED policy (relaxed) and re-verifies it", async () => {
  const { mod, mock, fw } = await boot();
  assert.equal((await mod.handleMessage({ cmd: "chooseNormal" })).ok, true);
  await flush();
  assert.equal(fw.peerValue, true, "normal committed: peer connections enabled");
  mock.gateSets = true;
  try {
    const p = mod.handleMessage({ cmd: "setProxy", proxy: P, proxyEnabled: true }); // write held
    await flush();
    // A drift event during the pending window: the STRICTER pending policy is applied now.
    mock.onWebRtcChange!({ value: true, levelOfControl: "controlled_by_this_extension" });
    await flush();
    assert.equal(fw.peerValue, false, "pending proxy: strict policy applied (needs P1: not behind the held write)");
    mock.gatedSets.splice(0).forEach((g) => g.reject(new Error("disk full")));
    mock.gateSets = false;
    const r = await p;
    await flush();
    assert.equal(r.ok, false);
    assert.equal(fw.peerValue, true, "rolled back: WebRTC returns to the committed normal value (M3: no re-apply leaves it strict)");
    const st = await mod.handleMessage({ cmd: "getState" });
    assert.equal(st.debug.verifiedKey, "pc-on/default", "and it is VERIFIED for the restored policy");
    assert.equal(st.webRtcVerified, true);
    assert.equal(st.state.webRtcControlFailed, false);
  } finally {
    drainGates(mock);
  }
});

test("M2: after a rollback the old verification is dropped synchronously; protected routing waits for the fresh readback", async () => {
  // Committed proxy A certified (verified key pc-off). setProxy(B) is rejected; the
  // restore must NOT keep trusting the verification taken before/while B was
  // pending: until the fresh apply + readback completes, A's route stays closed.
  const { mod, mock, fw } = await certifiedProxy();
  mock.gateSets = true;
  const peer = holdPeerSets();
  try {
    const p = mod.handleMessage({ cmd: "setProxy", proxy: P2, proxyEnabled: true });
    await flush();
    mock.gatedSets.splice(0).forEach((g) => g.reject(new Error("disk full")));
    mock.gateSets = false;
    const r = await p.catch(() => ({ ok: false }));
    await flush();
    assert.equal(r.ok, false);
    assert.equal(peer.held() >= 1, true, "the restore's apply is in flight (held)");
    const st = await mod.handleMessage({ cmd: "getState" });
    assert.equal(st.debug.verifiedKey, null, "the stale verification was dropped by the rollback");
    assert.equal(routeOf(mock).cancel, true, "A's protected route stays closed until the fresh readback");
    peer.release();
    await flush();
    const st2 = await mod.handleMessage({ cmd: "getState" });
    assert.equal(st2.webRtcVerified, true);
    await mod.handleMessage({ cmd: "probeNow" });
    await flush();
    assert.equal(routeOf(mock).cancel, false, "re-proven and re-verified: routes again");
  } finally {
    peer.release();
    drainGates(mock);
  }
});

test("M10 + purity: a verification of an older policy certifies nothing once the required policy changed", async () => {
  const { mod, mock, fw } = await boot();
  assert.equal((await mod.handleMessage({ cmd: "chooseNormal" })).ok, true);
  await flush();
  const base = (await mod.handleMessage({ cmd: "getState" })).debug;
  fw.echo = false; // isolate: no onChange echo of our own set() may rescue the stale result
  const peer = holdPeerSets();
  try {
    // An apply of the RELAXED policy is in flight (held)...
    const inflight = mod.enforcement.request();
    await flush();
    assert.equal(peer.held(), 1);
    // ...and the required policy becomes strict WITHOUT a new request: a held setProxy
    // write makes the live state strict; nothing re-requests enforcement yet.
    mock.gateSets = true;
    const sp = mod.handleMessage({ cmd: "setProxy", proxy: P, proxyEnabled: true });
    await flush();
    // A drift event that MATCHES the new requirement: asking what policy is needed
    // must not change what the in-flight apply is attributed to.
    mock.onWebRtcChange!({ value: false, levelOfControl: "controlled_by_this_extension" });
    await flush();
    peer.release();
    await flush(); // (inflight itself settles only after its mirror write: storage is held)
    const st = (await mod.handleMessage({ cmd: "getState" })) as { debug: any; webRtcVerified: boolean; state: any }; // eslint-disable-line @typescript-eslint/no-explicit-any
    assert.equal(fw.peerValue, true, "the relaxed value is what is effective at this instant");
    assert.equal(st.webRtcVerified, false, "the relaxed apply must not certify the strict requirement");
    assert.equal(st.debug.verifiedKey === "pc-off/disable_non_proxied_udp", false, "no strict verification without a strict apply");
    assert.equal(st.debug.staleCount > base.staleCount, true, "the obsolete result is counted stale");
    assert.equal(st.debug.verifiedCount, base.verifiedCount, "and is not counted as a verification");
    assert.equal(st.state.webRtcControlFailed, true, "enforcement stays unverified");
    mock.gatedSets.splice(0).forEach((g) => g.reject(new Error("disk full")));
    mock.gateSets = false;
    await sp;
    await inflight;
    // (The write was rejected: the committed normal state needs the relaxed value.)
    // Only a FRESH apply and readback certifies what is required now.
    await mod.enforcement.request();
    await flush();
    const st2 = await mod.handleMessage({ cmd: "getState" });
    assert.equal(st2.debug.verifiedKey, "pc-on/default");
    assert.equal(st2.webRtcVerified, true);
  } finally {
    peer.release();
    drainGates(mock);
  }
});
