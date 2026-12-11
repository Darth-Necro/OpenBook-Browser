// SPDX-License-Identifier: MPL-2.0
// Stream A2 regressions 1, 5, 6, 7, 8 and the status-truthfulness contract.
// A "restart" boots a NEW instance of the real background module against the
// exact bytes the previous instance persisted (JSON round trip), so the real
// loader decides what survives. Everything is observed through production entry
// points (handleMessage and the two registered request callbacks) plus the
// effective WebRTC value of a mock whose value changes when set() succeeds.
import test from "node:test";
import assert from "node:assert/strict";
import { drainGates, type MockCtl } from "./txnhelpers.js";
import { mockWithWebrtc, settle, routeOf, probeOnlyOk, P, P2, type WebRtcMock } from "./statehelpers.js";

const KEY = "proxyManagerState";
const A = `socks://${P.host}:${P.port}`;
const BLACKHOLE = "socks://127.0.0.1:9";
let boots = 0;

interface Boot {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  mod: any;
  mock: MockCtl;
  wr: WebRtcMock;
}
async function boot(store?: Record<string, unknown>, opts: { holdLoad?: boolean; deadProbes?: boolean } = {}): Promise<Boot> {
  const { mock, wr } = mockWithWebrtc();
  if (store) mock.store = JSON.parse(JSON.stringify(store)) as Record<string, unknown>;
  if (opts.holdLoad) mock.gateInitialGet = true;
  probeOnlyOk(mock, opts.deadProbes ? [] : [P.checkUrl, P2.checkUrl]);
  // A new module INSTANCE per boot (query string), same sources, same loader.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const mod: any = await import(`../src/background.ts?boot=${++boots}`);
  await settle();
  return { mod, mock, wr };
}
const status = async (b: Boot): Promise<string> => (await b.mod.handleMessage({ cmd: "getState" })).status;
const never = (b: Boot, what: string): void => {
  assert.notEqual(routeOf(b.mock).proxy, "direct", `${what}: must never be direct`);
};

test("1: normal onboarding -> enable kill switch -> restart from exact saved bytes", async () => {
  const b = await boot();
  assert.equal(await status(b), "blocked", "fresh profile: gated, not direct");
  assert.equal((await b.mod.handleMessage({ cmd: "chooseNormal" })).ok, true);
  await settle();
  assert.equal(routeOf(b.mock).proxy, "direct");
  assert.equal(await status(b), "direct");
  assert.equal((await b.mod.handleMessage({ cmd: "setKillSwitch", killSwitch: true })).ok, true);
  await settle();
  assert.equal(routeOf(b.mock).cancel, true, "kill switch on under normal blocks");
  assert.equal(await status(b), "blocked");
  const saved = JSON.parse(JSON.stringify(b.mock.store)) as Record<string, unknown>;

  const r = await boot(saved);
  const got = await r.mod.handleMessage({ cmd: "getState" });
  assert.equal(got.corrupt, false, "the loader accepts what the runtime wrote");
  assert.equal(got.state.connectionChoice, "normal");
  assert.equal(got.state.killSwitch, true, "the saved kill switch survives the restart");
  assert.equal(r.mod.wouldCancel(), true);
  assert.equal(got.status, "blocked");
  never(r, "restart");
});

test("6: normal -> proxy -> kill switch off -> uncheck routing (endpoint retained) -> save -> restart", async () => {
  const b = await boot();
  await b.mod.handleMessage({ cmd: "chooseNormal" });
  assert.equal((await b.mod.handleMessage({ cmd: "setProxy", proxy: P, proxyEnabled: true })).ok, true);
  assert.equal((await b.mod.handleMessage({ cmd: "setKillSwitch", killSwitch: false })).ok, true);
  const save = await b.mod.handleMessage({ cmd: "setProxy", proxy: P, proxyEnabled: false });
  assert.equal(save.ok, true, JSON.stringify(save.error));
  await settle();
  assert.equal(save.status, "paused", "a switched-off proxy is paused, never direct");
  never(b, "paused");
  const saved = JSON.parse(JSON.stringify(b.mock.store)) as Record<string, unknown>;

  const r = await boot(saved);
  const got = await r.mod.handleMessage({ cmd: "getState" });
  assert.equal(got.corrupt, false, "the loader must accept the saved paused record");
  assert.equal(got.state.proxy.host, P.host, "endpoint fields retained");
  assert.equal(got.state.proxy.port, P.port);
  assert.equal(got.state.proxy.checkUrl, P.checkUrl);
  assert.equal(got.state.proxyEnabled, false);
  assert.equal(got.status, "paused");
  assert.equal(r.mod.wouldCancel(), true);
  never(r, "restart");
});

test("5: returning saved proxy -> held initial load -> partial kill-switch edit -> release -> endpoint untouched", async () => {
  const saved = { schemaVersion: 2, connectionChoice: "proxy", proxyEnabled: true,
    proxy: { ...P, username: "alice" }, killSwitch: true, health: "healthy", consecutiveFailures: 0, webRtcControlFailed: false };
  const b = await boot({ [KEY]: saved }, { holdLoad: true });
  const before = b.mock.setCount;
  const loading = await b.mod.handleMessage({ cmd: "getState" });
  assert.equal(loading.init, "loading", "getState says the load has not finished");
  assert.equal(loading.status, "pending", "defaults are never presented as the loaded user config");
  assert.notEqual(loading.status, "direct");
  assert.equal(routeOf(b.mock).cancel, true);
  const edit = await b.mod.handleMessage({ cmd: "setKillSwitch", killSwitch: false });
  assert.equal(edit.ok, false);
  assert.equal(edit.error, "not-ready");
  assert.equal(b.mock.setCount, before, "the refused partial edit wrote nothing");
  b.mock.releaseInitialGet!();
  await settle();
  const ready = await b.mod.handleMessage({ cmd: "getState" });
  assert.equal(ready.init, "ready");
  assert.equal(ready.state.proxy.host, P.host);
  const ok = await b.mod.handleMessage({ cmd: "setKillSwitch", killSwitch: false });
  assert.equal(ok.ok, true);
  await settle();
  const persisted = b.mock.store[KEY] as { proxy: Record<string, unknown>; connectionChoice: string; proxyEnabled: boolean; killSwitch: boolean };
  assert.deepEqual(persisted.proxy, { ...P, username: "alice" }, "every untouched endpoint field is preserved byte for byte");
  assert.equal(persisted.connectionChoice, "proxy");
  assert.equal(persisted.proxyEnabled, true);
  assert.equal(persisted.killSwitch, false, "only the kill switch changed");
});

test("8a: valid migrations load; corrupt storage fails closed and is reported as corrupt (not direct), writing nothing", async () => {
  // Legacy v1 record: no connectionChoice, enabled proxy => documented migration to a proxy profile.
  const v1 = { schemaVersion: 1, proxyEnabled: true, proxy: P, killSwitch: true, health: "healthy" };
  const m = await boot({ [KEY]: v1 });
  const got = await m.mod.handleMessage({ cmd: "getState" });
  assert.equal(got.corrupt, false);
  assert.equal(got.state.proxy.host, P.host);
  assert.notEqual(got.status, "direct");

  // Corrupt: a string where an object belongs; and an object with a bad field.
  for (const bad of ["garbage", { schemaVersion: 2, connectionChoice: "normal", proxyEnabled: "yes", proxy: null, killSwitch: false }, { schemaVersion: 99 }]) {
    const c = await boot({ [KEY]: bad });
    const r = await c.mod.handleMessage({ cmd: "getState" });
    assert.equal(r.status, "corrupt", JSON.stringify(bad));
    assert.equal(r.corrupt, true);
    assert.equal(c.mod.wouldCancel(), true);
    never(c, "corrupt");
    assert.equal(JSON.stringify(c.mock.store[KEY]), JSON.stringify(bad), "loading never rewrites a corrupt record");
  }
});

test("8b: storage unreadable at startup is 'unavailable' (fail closed), not direct and not a fresh profile", async () => {
  const { mock } = mockWithWebrtc();
  (globalThis as unknown as { browser: { storage: { local: { get: unknown } } } }).browser.storage.local.get = async () => {
    throw new Error("disk gone");
  };
  probeOnlyOk(mock, [P.checkUrl]);
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const mod: any = await import(`../src/background.ts?boot=${++boots}`);
  await settle();
  const r = await mod.handleMessage({ cmd: "getState" });
  assert.equal(r.status, "unavailable");
  assert.equal(r.init, "failed");
  assert.equal(mod.wouldCancel(), true);
  assert.notEqual(routeOf(mock).proxy, "direct");
  assert.equal((await mod.handleMessage({ cmd: "setKillSwitch", killSwitch: false })).error, "storage-unreadable");
});

test("8c: interrupted transitions (fresh and returning): a held write that never lands leaves the last durable bytes in force after restart", async () => {
  // FRESH profile: the normal choice is in flight when the browser dies.
  const f = await boot();
  f.mock.gateSets = true;
  const choosing = f.mod.handleMessage({ cmd: "chooseNormal" });
  await settle();
  const mid = await f.mod.handleMessage({ cmd: "getState" });
  assert.equal(mid.status, "pending", "blocked while the write is in flight, and said so");
  assert.equal(routeOf(f.mock).cancel, true);
  never(f, "fresh pending");
  assert.equal(f.mock.store[KEY], undefined, "nothing durable yet");
  const crashedFresh = JSON.parse(JSON.stringify(f.mock.store)) as Record<string, unknown>;
  drainGates(f.mock);
  await choosing;
  const r1 = await boot(crashedFresh);
  assert.equal((await r1.mod.handleMessage({ cmd: "getState" })).state.connectionChoice, "unset", "the unsaved choice is forgotten, fail closed");
  assert.equal(r1.mod.wouldCancel(), true);

  // RETURNING profile: A saved; relaxing write in flight at the crash.
  const saved = { schemaVersion: 2, connectionChoice: "proxy", proxyEnabled: true, proxy: P, killSwitch: true, health: "healthy", consecutiveFailures: 0, webRtcControlFailed: false };
  const g = await boot({ [KEY]: saved });
  await g.mod.handleMessage({ cmd: "probeNow" });
  await settle();
  assert.equal(routeOf(g.mock).proxy, A);
  g.mock.gateSets = true;
  const relax = g.mod.handleMessage({ cmd: "chooseNormal" });
  await settle();
  never(g, "returning pending relaxation");
  const rr = await g.mod.handleMessage({ cmd: "getState" });
  assert.equal(rr.route.kind, "proxy", "the acknowledged route A is still the authorized one");
  assert.equal(rr.pending, true);
  assert.equal(rr.status, "protected", "the route in force is A; the pending change is flagged separately");
  const crashedReturning = JSON.parse(JSON.stringify(g.mock.store)) as Record<string, unknown>;
  drainGates(g.mock);
  await relax;
  const r2 = await boot(crashedReturning, { deadProbes: true });
  const back = await r2.mod.handleMessage({ cmd: "getState" });
  assert.equal(back.state.connectionChoice, "proxy");
  assert.equal(back.state.proxy.host, P.host);
  assert.equal(r2.mod.wouldCancel(), true, "health is never trusted from disk: blocked until re-proven");
});

test("7a: overlapping endpoint changes: only the acknowledged endpoint is ever authorized, never a queued or failed one", async () => {
  const b = await boot();
  await b.mod.handleMessage({ cmd: "chooseNormal" });
  assert.equal((await b.mod.handleMessage({ cmd: "setProxy", proxy: P, proxyEnabled: true })).ok, true);
  await b.mod.handleMessage({ cmd: "probeNow" });
  await settle();
  assert.equal(routeOf(b.mock).proxy, A);
  const C = { ...P2, host: "10.0.0.3", checkUrl: "https://check3.example/ok" };
  b.mock.gateSets = true;
  try {
    const setB = b.mod.handleMessage({ cmd: "setProxy", proxy: P2, proxyEnabled: true });
    await settle();
    const setC = b.mod.handleMessage({ cmd: "setProxy", proxy: C, proxyEnabled: true });
    await settle();
    for (const step of ["B pending, C queued"]) {
      const route = routeOf(b.mock);
      assert.ok(route.cancel, step + ": a just-changed, unproven config blocks");
      assert.equal(route.proxy, BLACKHOLE, step);
    }
    // B's write lands, C's is rejected: B is the acknowledged config but has no proof.
    b.mock.gatedSets.shift()!.resolve();
    await settle();
    b.mock.gatedSets.shift()!.reject(new Error("disk full"));
    b.mock.gateSets = false;
    assert.equal((await setB).ok, true);
    assert.equal((await setC).ok, false);
    await settle();
    assert.equal(b.mod.getCommittedState().proxy.host, P2.host);
    assert.equal(b.mod.getState().proxy.host, P2.host);
    const persisted = b.mock.store[KEY] as { proxy: { host: string } };
    assert.equal(persisted.proxy.host, P2.host, "persisted == committed == live");
    // B's own probe (kicked after its ack / the rollback) succeeded: B routes, A and C never do.
    await b.mod.handleMessage({ cmd: "probeNow" });
    await settle();
    assert.equal(routeOf(b.mock).proxy, `socks://${P2.host}:${P2.port}`);
    assert.ok(b.mock.fetched.some((u) => u.startsWith(P2.checkUrl)), "B was probed with its own check URL");
    assert.ok(!b.mock.fetched.some((u) => u.startsWith(C.checkUrl)), "the rejected C was never probed");
  } finally { drainGates(b.mock); }
});

test("7b: a late probe of A completing after B was installed never certifies B", async () => {
  const b = await boot();
  await b.mod.handleMessage({ cmd: "chooseNormal" });
  await b.mod.handleMessage({ cmd: "setProxy", proxy: P, proxyEnabled: true });
  await settle();
  probeOnlyOk(b.mock, [P.checkUrl]); // only A is alive
  b.mock.gateFetch = true;
  const late = b.mod.handleMessage({ cmd: "probeNow" }); // A probe held
  await settle();
  assert.equal((await b.mod.handleMessage({ cmd: "setProxy", proxy: P2, proxyEnabled: true })).ok, true);
  b.mock.gateFetch = false;
  b.mock.gatedFetches.splice(0).forEach((f) => f.resolve()); // A's probe lands late: ok
  await late;
  await settle();
  assert.equal(b.mod.getState().proxy.host, P2.host);
  assert.notEqual(routeOf(b.mock).proxy, `socks://${P2.host}:${P2.port}`, "B has no proof of its own (its check URL is dead)");
  assert.equal(b.mod.wouldCancel(), true);
  assert.notEqual((b.mock.store[KEY] as { health: string }).health, "healthy");
});

test("7c: control API rejection and effective-setting drift: blocked and honestly labelled until the effective value is verified", async () => {
  const b = await boot();
  await b.mod.handleMessage({ cmd: "chooseNormal" });
  await b.mod.handleMessage({ cmd: "setProxy", proxy: P, proxyEnabled: true });
  await settle();
  await b.mod.handleMessage({ cmd: "probeNow" });
  await settle();
  assert.equal(routeOf(b.mock).proxy, A);
  assert.equal(await status(b), "protected");
  assert.equal(b.wr.value, false);

  // Effective-setting drift: a competing controller flips WebRTC on and pins it.
  b.wr.pinned = true;
  b.wr.value = true;
  b.mock.onWebRtcChange!({ value: true, levelOfControl: "controlled_by_other_extensions" });
  assert.equal(routeOf(b.mock).cancel, true, "drift is acted on in the same synchronous turn");
  assert.equal(routeOf(b.mock).proxy, BLACKHOLE);
  await settle();
  await b.mod.handleMessage({ cmd: "probeNow" });
  await settle();
  assert.equal(b.wr.value, true, "the competing controller still holds the effective value");
  assert.equal(routeOf(b.mock).cancel, true, "readback mismatch keeps routing closed");
  assert.equal(await status(b), "unverified", "path proven, enforcement unverified: protected-unverified, never protected");

  // Control API rejection (set throws) is also unverified.
  b.wr.pinned = false;
  b.wr.setError = new Error("privacy API rejected");
  await b.mod.handleMessage({ cmd: "probeNow" });
  await settle();
  assert.equal(routeOf(b.mock).cancel, true);
  assert.equal(await status(b), "unverified");

  // Recovery: the control works again and the effective value is read back as disabled.
  b.wr.setError = null;
  await b.mod.handleMessage({ cmd: "probeNow" });
  await settle();
  assert.equal(b.wr.value, false);
  assert.equal(routeOf(b.mock).proxy, A);
  assert.equal(await status(b), "protected");
});

test("7d: failed persistence of a setProxy leaves persisted, committed and live state and the route unchanged", async () => {
  const b = await boot();
  await b.mod.handleMessage({ cmd: "chooseNormal" });
  await b.mod.handleMessage({ cmd: "setProxy", proxy: P, proxyEnabled: true });
  await settle();
  await b.mod.handleMessage({ cmd: "probeNow" });
  await settle();
  const bytes = JSON.stringify(b.mock.store[KEY]);
  b.mock.failNextSet = new Error("disk full");
  const r = await b.mod.handleMessage({ cmd: "setProxy", proxy: P2, proxyEnabled: true });
  await settle();
  assert.equal(r.ok, false);
  assert.equal(r.error, "storage-write-failed");
  assert.equal(JSON.stringify(b.mock.store[KEY]), bytes, "persisted bytes unchanged");
  assert.equal(b.mod.getCommittedState().proxy.host, P.host);
  assert.equal(b.mod.getState().proxy.host, P.host);
  await b.mod.handleMessage({ cmd: "probeNow" });
  await settle();
  assert.equal(routeOf(b.mock).proxy, A, "A re-proven and routed; B never");
  assert.equal(b.wr.value, false);
});

test("status truthfulness: every blocking callback state is reported as a blocking status, never direct/protected", async () => {
  const b = await boot();
  await b.mod.handleMessage({ cmd: "chooseNormal" });
  await b.mod.handleMessage({ cmd: "setProxy", proxy: P, proxyEnabled: true });
  await settle();
  const seen = new Set<string>();
  const check = async (): Promise<string> => {
    const r = await b.mod.handleMessage({ cmd: "getState" });
    if (routeOf(b.mock).cancel) assert.ok(!["direct", "protected", "proxied-dns-local"].includes(r.status), `blocking but reported ${r.status}`);
    seen.add(r.status);
    return r.status as string;
  };
  b.mock.gateFetch = true;
  await b.mod.handleMessage({ cmd: "setProxy", proxy: P2, proxyEnabled: true }); // unproven B, probe held
  await settle();
  assert.equal(routeOf(b.mock).cancel, true);
  assert.equal(await check(), "blocked");
  b.mock.gateSets = true;
  const ks = b.mod.handleMessage({ cmd: "setKillSwitch", killSwitch: true });
  await settle();
  // Unrelated derived writes (enforcement mirror) may be queued ahead of the kill-switch write: land them.
  for (let i = 0; i < 4 && !b.mock.gatedSets.some((g) => (g.obj[KEY] as { killSwitch: boolean }).killSwitch === true); i++) {
    b.mock.gatedSets.shift()?.resolve();
    await settle();
  }
  assert.equal(await check(), "pending", "blocked AND a change awaits its write");
  b.mock.gatedSets.splice(0).forEach((g) => g.resolve());
  b.mock.gateSets = false;
  await ks;
  b.mock.gateFetch = false;
  b.mock.gatedFetches.splice(0).forEach((f) => f.resolve());
  await settle();
  const done = await b.mod.handleMessage({ cmd: "getState" });
  assert.equal(done.status, "protected");
  assert.equal(done.route.kind, "proxy");
  assert.deepEqual([...seen].sort(), ["blocked", "pending", "protected"].filter((x) => seen.has(x)).sort());
});
