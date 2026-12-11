// SPDX-License-Identifier: MPL-2.0
// T2-02 integration test: drive the REAL background controller through the
// reproduced race — proxy A's probe succeeds, its enforcement is paused, the
// user switches to proxy B, then A's stale enforcement completes. A must NOT
// certify B. Uses a controllable browser mock + deferred WebRTC set.
import test from "node:test";
import assert from "node:assert/strict";

const tick = () => new Promise((r) => setTimeout(r, 0));

function installMock() {
  const setResolvers: Array<(v: boolean) => void> = [];
  const store: Record<string, unknown> = {};
  const noop = () => undefined;
  (globalThis as unknown as { browser: unknown }).browser = {
    runtime: { id: "proxy-manager@openbook.browser", onMessage: { addListener: noop } },
    storage: {
      local: {
        async get(key: string) { return key in store ? { [key]: store[key] } : {}; },
        async set(obj: Record<string, unknown>) { Object.assign(store, obj); }
      }
    },
    privacy: {
      network: {
        peerConnectionEnabled: {
          set: () => new Promise<boolean>((res) => setResolvers.push(res)),
          get: async () => ({ value: false, levelOfControl: "controlled_by_this_extension" }),
          onChange: { addListener: noop }
        }
        // webRTCIPHandlingPolicy intentionally omitted (feature-detected)
      }
    },
    webRequest: { onBeforeRequest: { addListener: noop } },
    proxy: {
      onRequest: { addListener: noop },
      // ADR-0048: the browser-level start-up block, as the real browser reports it.
      settings: {
        set: async () => true,
        get: async () => ({
          value: { proxyType: "manual", socks: "127.0.0.1:9", socksVersion: 5, proxyDNS: true,
                   http: "", ssl: "", passthrough: "" }
        })
      }
    }
  };
  // probe HEAD always succeeds immediately.
  (globalThis as unknown as { fetch: unknown }).fetch = async () => ({ ok: true });
  const flushSet = (v: boolean) => { const r = setResolvers.shift(); if (r) r(v); };
  const pendingSets = () => setResolvers.length;
  return { flushSet, pendingSets };
}

test("T2-02: proxy A's paused enforcement cannot certify a newly-configured proxy B", async () => {
  const mock = installMock();
  const mod: any = await import("../src/background.js");
  // Let init() run: loadState (fresh) + enforcement.request() (one set) + runProbe (no proxy).
  await tick(); await tick();
  mock.flushSet(true);            // resolve init enforcement
  await tick(); await tick();

  const A = { type: "socks", host: "127.0.0.1", port: 9050, proxyDNS: true, checkUrl: "https://a.check/" };
  const B = { type: "socks", host: "127.0.0.1", port: 9150, proxyDNS: true }; // NO checkUrl -> B never self-certifies

  // Configure A (its setProxy enforcement is pending until we flush).
  const pA = mod.handleMessage({ cmd: "setProxy", proxy: A, proxyEnabled: true });
  await tick();
  mock.flushSet(true);            // A's setProxy enforcement done -> fires runProbe(A)
  await pA;
  // runProbe(A): fetch ok, then awaits enforcement.request() -> a pending set.
  await tick(); await tick();
  assert.ok(mock.pendingSets() >= 1, "A's probe enforcement should be pending (the race window)");

  // While A's probe enforcement is paused, switch to B.
  const pB = mod.handleMessage({ cmd: "setProxy", proxy: B, proxyEnabled: true });
  await tick();

  // Now let the paused enforcements complete (A's probe first, then B's setProxy).
  mock.flushSet(true);            // A's probe enforcement resolves -> guard: epoch changed -> DISCARD
  await tick(); await tick();
  mock.flushSet(true);            // B's setProxy enforcement
  await tick(); await tick();
  await pB;
  // Drain any further enforcement requests deterministically.
  for (let i = 0; i < 4; i++) { mock.flushSet(true); await tick(); }

  const st = mod.getState();
  // The current proxy is B; B has no checkUrl so it can never be proven healthy.
  // A's stale probe MUST NOT have committed health="healthy" onto B.
  assert.notEqual(st.health, "healthy",
    "proxy A's stale probe certified proxy B as healthy (T2-02 regression)");
});
