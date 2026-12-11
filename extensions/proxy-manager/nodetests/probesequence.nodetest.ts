// SPDX-License-Identifier: MPL-2.0
// Stream A3 / review finding P2 (+ weak regression M11; attribution):
// probe sequencing and attribution. Each probe takes a sequence number when it
// starts; a result may certify or be recorded only while no newer probe has
// started. Built on the faithful fake.
import test from "node:test";
import assert from "node:assert/strict";
import { faithfulBrowser, holdPeerSets } from "./faithful.js";
import { tick, settle, routeOf, P, P2 } from "./statehelpers.js";
import { drainGates } from "./txnhelpers.js";

let boots = 0;
type Env = { mod: any; mock: ReturnType<typeof faithfulBrowser>["mock"]; fw: ReturnType<typeof faithfulBrowser>["fw"]; fetches: Array<{ url: string; resolve(ok: boolean): void; signal: AbortSignal }>; plan: { mode: "ok" | "hold" | "fail" } }; // eslint-disable-line @typescript-eslint/no-explicit-any
async function boot(): Promise<Env> {
  const { mock, fw } = faithfulBrowser();
  const fetches: Env["fetches"] = [];
  const plan: Env["plan"] = { mode: "ok" };
  // An abortable probe fetch: "ok" answers for known check URLs, "fail" answers not-ok,
  // "hold" parks until the test settles it (or the extension aborts it).
  (globalThis as any).fetch = (url: string, init?: { signal?: AbortSignal }) => new Promise((res, rej) => { // eslint-disable-line @typescript-eslint/no-explicit-any
    mock.fetched.push(url);
    const known = url.startsWith(P.checkUrl) || url.startsWith(P2.checkUrl);
    if (plan.mode === "hold") {
      const signal = init?.signal as AbortSignal;
      signal.addEventListener("abort", () => rej(new Error("AbortError")));
      fetches.push({ url, signal, resolve: (ok) => res({ ok }) });
    } else {
      res({ ok: plan.mode === "ok" && known });
    }
  });
  const mod: any = await import(`../src/background.ts?probeseq=${++boots}`); // eslint-disable-line @typescript-eslint/no-explicit-any
  await settle();
  return { mod, mock, fw, fetches, plan };
}
const flush = async (): Promise<void> => { for (let i = 0; i < 60; i++) await tick(); };

async function certified(A: typeof P = P): Promise<Env> {
  const env = await boot();
  assert.equal((await env.mod.handleMessage({ cmd: "setProxy", proxy: A, proxyEnabled: true })).ok, true);
  await flush();
  await env.mod.handleMessage({ cmd: "probeNow" });
  await flush();
  assert.equal(routeOf(env.mock).cancel, false, "precondition: certified and routing");
  assert.equal(env.mod.getState().health, "healthy");
  return env;
}

test("P2: an OLDER ok probe resuming after a NEWER failed probe must not re-certify", async () => {
  const { mod, mock, fw, plan } = await certified();
  const peer = holdPeerSets();
  try {
    // Probe #1: its fetch is ok, then it parks in the enforcement apply (held).
    const p1 = mod.handleMessage({ cmd: "probeNow" });
    await flush();
    assert.equal(peer.held(), 1, "probe #1 is waiting on the WebRTC apply");
    // Probe #2 starts now and FAILS: a newer measurement revokes safety.
    plan.mode = "fail";
    const p2 = mod.handleMessage({ cmd: "probeNow" });
    await flush();
    assert.equal(routeOf(mock).cancel, true, "closed by the newer failed probe");
    // Let the older probe's enforcement finish and the older OK resume.
    mock.gateSets = true; // and hold its health write, the window the review found
    peer.release();
    await flush();
    assert.equal(routeOf(mock).cancel, true, "the older OK result must not re-open the path");
    assert.equal(mod.wouldCancel(), true);
    assert.notEqual(mod.getState().health, "healthy", "nor record healthy");
    mock.gateSets = false;
    mock.gatedSets.splice(0).forEach((g) => g.resolve());
    await Promise.all([p1, p2]);
    await flush();
    assert.equal(routeOf(mock).cancel, true, "still closed: the newest measurement failed");
    assert.equal(fw.peerValue, false);
  } finally {
    peer.release();
    drainGates(mock);
  }
});

test("P2: an older probe whose newer sibling OK'd is superseded too (sequence, not just failure)", async () => {
  const { mod, mock, plan } = await certified();
  const peer = holdPeerSets();
  try {
    const p1 = mod.handleMessage({ cmd: "probeNow" }); // OK, parked in enforcement
    await flush();
    const p2 = mod.handleMessage({ cmd: "probeNow" }); // a newer probe starts and also OKs
    await flush();
    peer.release();
    await Promise.all([p1, p2]);
    await flush();
    assert.equal(plan.mode, "ok");
    assert.equal(routeOf(mock).cancel, false, "the newest probe (OK) certifies");
    assert.equal(mod.getState().consecutiveFailures, 0);
  } finally {
    peer.release();
    drainGates(mock);
  }
});

test("M11: a setProxy request aborts the in-flight probe, so a rejected write is re-proven promptly", async () => {
  const { mod, mock, fetches, plan } = await certified();
  plan.mode = "hold";
  const pr = mod.handleMessage({ cmd: "probeNow" }); // probe of installed A in flight
  await flush();
  assert.equal(fetches.length, 1);
  plan.mode = "ok";
  mock.failNextSet = new Error("disk full");
  const r = await mod.handleMessage({ cmd: "setProxy", proxy: P2, proxyEnabled: true });
  assert.equal(r.ok, false);
  assert.equal(fetches[0]!.signal.aborted, true, "the probe measuring the soon-to-change config was aborted");
  await pr;
  await flush();
  // Rollback re-probes the restored A. Without the abort the held probe still owns
  // the single probe slot, so no re-probe runs and A stays unproven (blocked).
  assert.equal(mod.getState().proxy.host, P.host, "A restored");
  assert.equal(routeOf(mock).cancel, false, "A was re-proven after the rollback");
  assert.equal(mod.getState().health, "healthy");
});

test("attribution: a failure of proxy A's probe that lands while B is pending is never recorded against B", async () => {
  const { mod, mock, fetches, plan } = await certified();
  for (const stage of ["fetch", "enforcement"] as const) {
    plan.mode = "hold";
    const pr = mod.handleMessage({ cmd: "probeNow" });
    await flush();
    const peer = stage === "enforcement" ? holdPeerSets() : null;
    // B is requested and its write is held (live state B, committed still A).
    mock.gateSets = true;
    const setB = mod.handleMessage({ cmd: "setProxy", proxy: P2, proxyEnabled: true });
    await flush();
    // A's probe fails now. Its fetch was aborted by setProxy => already errored.
    for (const f of fetches.splice(0)) f.resolve(false);
    await flush();
    mock.gateSets = false;
    mock.gatedSets.splice(0).forEach((g) => g.resolve());
    peer?.release();
    plan.mode = "ok";
    await Promise.all([setB, pr]);
    await flush();
    const st = mod.getState();
    assert.equal(st.proxy.host, P2.host);
    assert.equal(st.consecutiveFailures, 0, `[${stage}] A's failure must not be counted against B`);
    assert.notEqual(st.health, "degraded");
    assert.equal(((mock.store as any).proxyManagerState).consecutiveFailures, 0, `[${stage}] nor persisted against B`); // eslint-disable-line @typescript-eslint/no-explicit-any
    // B needs its OWN proof: certify it, then go back to A for the next stage.
    await mod.handleMessage({ cmd: "probeNow" });
    await flush();
    assert.equal(routeOf(mock).cancel, false, `[${stage}] B proven by its own probe`);
    assert.equal((await mod.handleMessage({ cmd: "setProxy", proxy: P, proxyEnabled: true })).ok, true);
    await flush();
    await mod.handleMessage({ cmd: "probeNow" });
    await flush();
  }
});
