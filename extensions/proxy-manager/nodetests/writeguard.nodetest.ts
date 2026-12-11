// SPDX-License-Identifier: MPL-2.0
// Track C / proxy findings F2 + F3 + F6 + F9 (pass1): every command must
// persist ONLY states the loader accepts back unchanged, the user must always
// have an explicit way back to normal browsing, and the status shown must be the
// status routing really implements. Drives the REAL background.ts message
// handler and the REAL registered request callbacks.
import test from "node:test";
import assert from "node:assert/strict";
import { mockWithWebrtc, settle, reloaded, P, page } from "./statehelpers.js";

const { mock } = mockWithWebrtc();
// eslint-disable-next-line @typescript-eslint/no-explicit-any
let mod: any;
const blocked = (): boolean => mock.onBeforeRequest!(page).cancel;

/** The invariant every command must keep: what is persisted survives a restart intact. */
function assertRoundTrips(label: string): void {
  const rec = mock.store["proxyManagerState"] as Record<string, unknown> | undefined;
  if (rec === undefined) return;
  const re = reloaded(mock);
  assert.equal(re.corrupt, false, `${label}: persisted record must not be rejected by the loader`);
  assert.equal(re.state.connectionChoice, rec["connectionChoice"], `${label}: choice survives restart`);
  assert.equal(re.state.killSwitch, rec["killSwitch"], `${label}: kill switch survives restart`);
  assert.equal(re.state.proxyEnabled, rec["proxyEnabled"], `${label}: proxyEnabled survives restart`);
}

test("boot (fresh profile)", async () => {
  mod = await import("../src/background.js");
  await settle();
  assert.equal(blocked(), true);
});

test("F2-A: a fresh profile cannot save an unloadable 'kill switch off'; it stays blocked and says so", async () => {
  const r = await mod.handleMessage({ cmd: "setKillSwitch", killSwitch: false });
  await settle();
  assert.equal(r.ok, false, "the loader would force the kill switch back on, so the write is refused");
  assert.equal(r.error, "invalid-state");
  assert.equal(blocked(), true);
  assert.equal(r.status, "blocked", "displayed status must match the real (blocked) route");
  assert.notEqual(r.mode, "normal");
  assertRoundTrips("A");
});

test("F2-C: setProxy(null, enabled=true) is refused, not persisted as an unloadable record", async () => {
  const r = await mod.handleMessage({ cmd: "setProxy", proxy: null, proxyEnabled: true });
  await settle();
  assert.equal(r.ok, false);
  assert.equal(r.error, "proxy-required");
  assert.equal(mock.store["proxyManagerState"], undefined, "nothing was written");
  assert.equal(r.status, "blocked");
});

test("F1: normal + kill switch ON survives a restart and keeps blocking (loader never weakens)", async () => {
  assert.equal((await mod.handleMessage({ cmd: "chooseNormal" })).ok, true);
  await settle();
  assert.equal(blocked(), false, "explicit normal browsing is direct");
  const r = await mod.handleMessage({ cmd: "setKillSwitch", killSwitch: true });
  await settle();
  assert.equal(r.ok, true);
  assert.equal(blocked(), true);
  assert.equal(r.status, "blocked");
  assertRoundTrips("F1");
  // Real restart: run the real loader over what was persisted.
  await mod.loadState();
  assert.equal(mod.getState().killSwitch, true, "the saved kill switch must not be weakened on load");
  assert.equal(blocked(), true, "the real request callback still blocks after the reload");
  assert.equal(mock.onProxyRequest!(page).type !== "direct", true, "and the proxy callback does not go direct");
  // And it can be turned off again, explicitly.
  assert.equal((await mod.handleMessage({ cmd: "setKillSwitch", killSwitch: false })).ok, true);
  await settle();
  assert.equal(blocked(), false);
  await mod.loadState();
  assert.equal(blocked(), false);
});

test("F2-D: saving a DISABLED proxy while in normal browsing keeps normal browsing and survives a restart", async () => {
  const r = await mod.handleMessage({ cmd: "setProxy", proxy: P, proxyEnabled: false });
  await settle();
  assert.equal(r.ok, true);
  assertRoundTrips("D");
  await mod.loadState();
  assert.equal(mod.getState().connectionChoice, "normal", "the explicit normal choice is not destroyed by the restart");
  assert.equal(mod.getState().proxy.host, P.host, "the saved config is retained");
  assert.equal(blocked(), false);
  assert.equal(mod.getState().killSwitch, false);
});

test("F2-B2/F3: disabling an enabled proxy PAUSES it (blocked, config kept), is honest about it, and round-trips", async () => {
  assert.equal((await mod.handleMessage({ cmd: "setProxy", proxy: P, proxyEnabled: true })).ok, true);
  await settle();
  await mod.handleMessage({ cmd: "probeNow" });
  await settle();
  assert.equal(blocked(), false, "certified proxy profile routes");
  const r = await mod.handleMessage({ cmd: "setProxy", proxy: P, proxyEnabled: false });
  await settle();
  assert.equal(r.ok, true);
  assert.equal(blocked(), true, "a paused proxy blocks (it never silently goes direct)");
  assert.equal(r.status, "paused", "status must not say 'direct' while every request is cancelled; A2 reports the distinct paused state");
  assert.equal(r.mode, "proxy-paused");
  assert.equal(r.state.proxy.host, P.host);
  assertRoundTrips("B2");
  await mod.loadState();
  assert.equal(blocked(), true, "after a restart it is still blocked, config intact");
  assert.equal(mod.getState().proxy.host, P.host);
  assert.equal(mod.getState().connectionChoice, "proxy");
  // A paused state cannot be turned into direct by the kill-switch toggle alone.
  const k = await mod.handleMessage({ cmd: "setKillSwitch", killSwitch: false });
  assert.equal(k.ok, false);
  assert.equal(blocked(), true);
});

test("F3: the explicit way out: chooseNormal from a paused proxy profile restores direct browsing, durably", async () => {
  const r = await mod.handleMessage({ cmd: "chooseNormal" });
  await settle();
  assert.equal(r.ok, true);
  assert.equal(blocked(), false);
  assert.equal(r.status, "direct");
  assert.equal(r.mode, "normal");
  assertRoundTrips("exit");
  await mod.loadState();
  assert.equal(blocked(), false, "still normal after a restart: the user is never permanently blocked");
  assert.equal(mod.getState().proxy.host, P.host, "saved proxy config retained for later");
});

test("F2: removing the proxy config from a proxy profile returns to a blocked 'unset' profile (loadable), not an unloadable record", async () => {
  assert.equal((await mod.handleMessage({ cmd: "setProxy", proxy: P, proxyEnabled: true })).ok, true);
  await settle();
  const r = await mod.handleMessage({ cmd: "setProxy", proxy: null, proxyEnabled: false });
  await settle();
  assert.equal(r.ok, true);
  assertRoundTrips("remove");
  assert.equal(blocked(), true);
  assert.equal(r.state.connectionChoice, "unset");
  assert.equal(r.status, "blocked");
});
