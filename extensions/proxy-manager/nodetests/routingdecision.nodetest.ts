// SPDX-License-Identifier: MPL-2.0
// OB6-03 regression: ONE authoritative effective routing decision, shared by
// webRequest.onBeforeRequest and proxy.onRequest.
//
// The defect: installProxyHandler received `getState` (the LIVE, possibly
// PENDING intention) while the blocking listener applied the conservative
// live-AND-committed rule. During the window where a gate-OPENING choice was
// written but not yet durable, the two disagreed about the SAME request: the
// blocking listener cancelled page loads while the proxy handler answered
// { type: "direct" }. Browser-initiated traffic (OCSP / cert fetches) reaches
// proxy.onRequest WITHOUT passing through webRequest, so that "direct" was a
// real egress on the user's IP while the UI said "Blocked". Rejecting the write
// rolled the state back but never removed the window itself.
//
// These tests drive the ACTUAL callbacks background.ts registers on the mocked
// browser.webRequest.onBeforeRequest / browser.proxy.onRequest — captured by
// installMock() — not any helper.
import test from "node:test";
import assert from "node:assert/strict";
import { BLACKHOLE_PROXY } from "../src/proxy.js";
import {
  installMock, tick, pageRequest, browserRequest, drainGates,
  type MockCtl, type ProxyInfoLike
} from "./txnhelpers.js";

const mock: MockCtl = installMock();
// eslint-disable-next-line @typescript-eslint/no-explicit-any
let mod: any;

const PROXY_A = {
  type: "socks", host: "127.0.0.1", port: 9050, proxyDNS: true, checkUrl: "https://a.check/"
};
const PROXY_B = { type: "socks", host: "127.0.0.1", port: 9150, proxyDNS: true };

async function waitForGated(n: number): Promise<void> {
  for (let i = 0; i < 50 && mock.gatedSets.length < n; i++) await tick();
}

/** Ask BOTH registered callbacks about the same request. */
function ask(details = pageRequest()): { cancelled: boolean; info: ProxyInfoLike } {
  return {
    cancelled: mock.onBeforeRequest!(details).cancel,
    info: mock.onProxyRequest!(details)
  };
}

/**
 * The OB6-03 invariant, asserted on every scenario below: the two callbacks may
 * never disagree. If the blocking listener cancels the request, the proxy
 * handler must not answer "direct" for it.
 */
function assertAgree(where: string, details = pageRequest()): void {
  const { cancelled, info } = ask(details);
  if (cancelled) {
    assert.notEqual(info.type, "direct",
      `${where}: webRequest cancelled but proxy.onRequest answered {type:"direct"} (OB6-03)`);
  }
}

test("boot registers BOTH routing callbacks (the production entry points)", async () => {
  mod = await import("../src/background.js");
  await tick(); await tick(); await tick();
  assert.ok(mock.onBeforeRequest, "webRequest.onBeforeRequest listener must be registered");
  assert.ok(mock.onProxyRequest, "proxy.onRequest handler must be registered");
  assert.equal(mod.getState().connectionChoice, "unset", "fresh profile starts unset");
});

test("first-run unset: both callbacks block, and the proxy answer is the dead end", () => {
  const { cancelled, info } = ask();
  assert.equal(cancelled, true, "fresh profile must be fail-closed");
  assert.deepEqual(info, BLACKHOLE_PROXY, "blocked traffic must route to the dead end, never direct");
  // Browser-initiated traffic bypasses webRequest entirely: this is the answer
  // that actually decides whether the real IP leaks.
  assert.deepEqual(mock.onProxyRequest!(browserRequest()), BLACKHOLE_PROXY,
    "browser-initiated traffic must reach the dead end, never direct");
});

test("OB6-03: a PENDING first-run normal choice must not route direct (never-settling write)", async () => {
  mock.gateSets = true;
  mock.gatedSets = [];
  // handleMessage maps a commit() rejection to an ok:false RESPONSE, so this
  // promise resolves either way; teardown below releases the gate that settles it.
  const pNormal = mod.handleMessage({ cmd: "chooseNormal" });
  try {
    await waitForGated(1);
    assert.equal(mock.gatedSets.length, 1, "the durable write is in flight and held open");

    // THE reproduced window. Both callbacks are asked about the same request.
    const page = ask();
    assert.equal(page.cancelled, true,
      "the blocking listener cancels while the gate-opening choice is not durable");
    assert.notEqual(page.info.type, "direct",
      "proxy.onRequest answered {type:\"direct\"} for a request webRequest cancelled (OB6-03)");
    assert.deepEqual(page.info, BLACKHOLE_PROXY,
      "a pending gate-opening choice must route to the dead end until it is acknowledged");

    // The leak that webRequest cannot cover at all: OCSP / cert fetches.
    const oob = mock.onProxyRequest!(browserRequest());
    assert.notEqual(oob.type, "direct",
      "browser-initiated traffic (bypasses webRequest) went direct during the pending window (OB6-03)");
    assert.deepEqual(oob, BLACKHOLE_PROXY);

    // ... and the window must not be widened by a slow write: still closed.
    await tick(); await tick();
    assertAgree("pending normal, after further turns");

    // Rejecting the write rolls back; routing must still be closed.
    mock.gatedSets.shift()!.reject(new Error("QuotaExceededError"));
    const res = await pNormal;
    await tick(); await tick();
    assert.equal(res.ok, false, "a failed durable write must be reported as failure");
    const after = ask();
    assert.equal(after.cancelled, true, "after rejection the profile is still fail-closed");
    assert.deepEqual(after.info, BLACKHOLE_PROXY, "after rejection the proxy answer is the dead end");
  } finally {
    // Release the gate even if an assertion above threw, so the REST of this
    // file still runs and reports its own failures instead of deadlocking.
    drainGates(mock);
    await pNormal.catch(() => undefined);
  }
});

test("a DURABLY committed normal choice is the only path to direct — both callbacks agree", async () => {
  const res = await mod.handleMessage({ cmd: "chooseNormal" });
  await tick(); await tick();
  assert.equal(res.ok, true, "durable normal commit succeeds");
  const { cancelled, info } = ask();
  assert.equal(cancelled, false, "an acknowledged normal choice permits browsing");
  assert.equal(info.type, "direct", "and the proxy handler agrees it is plain direct browsing");
  assertAgree("committed normal");
});

test("rapid direct->proxy change: the pending proxy window blocks on BOTH callbacks", async () => {
  mock.gateSets = true;
  mock.gatedSets = [];
  const pProxy = mod.handleMessage({ cmd: "setProxy", proxy: PROXY_A, proxyEnabled: true });
  try {
    await waitForGated(1);
    const during = ask();
    assert.equal(during.cancelled, true, "a proxy whose path is unproven must block");
    assert.deepEqual(during.info, BLACKHOLE_PROXY,
      "an unproven proxy must not fall back to the still-committed direct route");
    assertAgree("pending proxy over committed normal");

    mock.gatedSets.shift()!.reject(new Error("QuotaExceededError"));
    const res = await pProxy;
    await tick(); await tick();
    assert.equal(res.ok, false, "the rejected proxy write is reported as failure");
    mock.gateSets = false;
    // Rolled back to the acknowledged normal choice; the callbacks still agree.
    assertAgree("after rejected proxy write");
  } finally {
    drainGates(mock);
    await pProxy.catch(() => undefined);
  }
});

test("a proven proxy routes BOTH callbacks through the configured endpoint", async () => {
  const res = await mod.handleMessage({ cmd: "setProxy", proxy: PROXY_A, proxyEnabled: true });
  assert.equal(res.ok, true, "proxy config committed");
  // Prove the path: the probe fetch succeeds and enforcement verifies.
  await mod.handleMessage({ cmd: "probeNow" });
  for (let i = 0; i < 10; i++) await tick();

  const { cancelled, info } = ask();
  assert.equal(cancelled, false, "a proven, verified proxy path must not be blocked");
  assert.equal(info.type, "socks", "traffic routes through the configured SOCKS proxy");
  assert.equal(info.host, "127.0.0.1");
  assert.equal(info.port, 9050);
  assert.equal(info.proxyDNS, true, "SOCKS must carry remote DNS");
  assertAgree("healthy proxy");
});

test("rapid proxy->proxy change: the new, unproven config blocks both callbacks immediately", async () => {
  // Switching to B (no checkUrl => can never self-certify) must close routing
  // the moment the configuration changes, not after the next probe interval.
  const p = mod.handleMessage({ cmd: "setProxy", proxy: PROXY_B, proxyEnabled: true });
  const duringCancel = mock.onBeforeRequest!(pageRequest()).cancel;
  const duringInfo = mock.onProxyRequest!(pageRequest());
  assert.equal(duringCancel, true, "a just-changed proxy configuration is unproven => block");
  assert.deepEqual(duringInfo, BLACKHOLE_PROXY,
    "and the answer is the dead end, not the previous proxy and not direct");
  const res = await p;
  await tick(); await tick();
  assert.equal(res.ok, true);
  assertAgree("after switching to an unprovable proxy");
  assert.equal(mock.onBeforeRequest!(pageRequest()).cancel, true,
    "a proxy with no check URL can never be proven => stays blocked");
});
