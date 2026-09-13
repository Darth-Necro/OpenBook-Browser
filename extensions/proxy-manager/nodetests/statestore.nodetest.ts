// SPDX-License-Identifier: MPL-2.0
// R4-04 / proposal §8 tests: stored-state schema validation + migration.
import test from "node:test";
import assert from "node:assert/strict";
import { parseStoredState, connectionMode } from "../src/statestore.js";
import { STATE_SCHEMA_VERSION } from "../src/types.js";

const socks = { type: "socks", host: "127.0.0.1", port: 9050, proxyDNS: true, checkUrl: "https://check.example/" };

test("absent storage => fresh, fail-closed, connectionChoice unset", () => {
  const r = parseStoredState(undefined, false);
  assert.equal(r.isFresh, true);
  assert.equal(r.corrupt, false);
  assert.equal(r.state.killSwitch, true);
  assert.equal(r.state.connectionChoice, "unset");
  assert.equal(connectionMode(r.state, r.corrupt), "unconfigured");
});

test("present but non-object => corrupt, fail-closed, NOT reset to direct", () => {
  for (const bad of [42, "state", [1, 2], true]) {
    const r = parseStoredState(bad, true);
    assert.equal(r.isFresh, false, `bad=${JSON.stringify(bad)}`);
    assert.equal(r.corrupt, true);
    assert.equal(r.state.killSwitch, true, "corrupt existing profile must stay fail-closed");
    assert.equal(connectionMode(r.state, r.corrupt), "config-error");
  }
});

test("explicit normal choice is honored (direct browsing, not blocked)", () => {
  const r = parseStoredState(
    { connectionChoice: "normal", killSwitch: false, proxyEnabled: false, proxy: null },
    true
  );
  assert.equal(r.corrupt, false);
  assert.equal(r.state.killSwitch, false);
  assert.equal(r.state.connectionChoice, "normal");
  assert.equal(connectionMode(r.state, r.corrupt), "normal");
});

test("invalid saved proxy (type 'direct') => proxy nulled, kill switch forced on, corrupt", () => {
  const r = parseStoredState(
    { connectionChoice: "proxy", killSwitch: false, proxyEnabled: true, proxy: { type: "direct", host: "x", port: 1, proxyDNS: false } },
    true
  );
  assert.equal(r.state.proxy, null);
  assert.equal(r.state.killSwitch, true, "must force fail-closed, never silently go direct");
  assert.equal(r.corrupt, true);
});

test("SOCKS without proxyDNS is rejected as invalid (leak) => forced closed", () => {
  const r = parseStoredState(
    { connectionChoice: "proxy", killSwitch: false, proxyEnabled: true, proxy: { ...socks, proxyDNS: false } },
    true
  );
  assert.equal(r.state.proxy, null);
  assert.equal(r.state.killSwitch, true);
  assert.equal(r.corrupt, true);
});

test("proxy chosen but disabled => blocked, not direct", () => {
  const r = parseStoredState(
    { connectionChoice: "proxy", killSwitch: false, proxyEnabled: false, proxy: socks },
    true
  );
  assert.equal(r.state.killSwitch, true, "a chosen-but-disabled proxy must block, never fall to direct");
});

test("valid proxy config loads, health forced unknown, webRtc unverified", () => {
  const r = parseStoredState(
    { connectionChoice: "proxy", killSwitch: false, proxyEnabled: true, proxy: socks, health: "healthy", consecutiveFailures: 5, webRtcControlFailed: false },
    true
  );
  assert.equal(r.corrupt, false);
  assert.ok(r.state.proxy);
  assert.equal(r.state.health, "unknown", "never trust a persisted 'healthy'");
  assert.equal(r.state.consecutiveFailures, 0);
  assert.equal(r.state.webRtcControlFailed, true, "must re-verify WebRTC after load");
  assert.equal(r.state.schemaVersion, STATE_SCHEMA_VERSION);
  assert.equal(connectionMode(r.state, r.corrupt), "proxy-connecting");
});

test("migration: old shape without schemaVersion is upgraded", () => {
  const r = parseStoredState(
    { proxyEnabled: true, proxy: socks, killSwitch: true, health: "healthy", consecutiveFailures: 3 },
    true
  );
  assert.equal(r.state.schemaVersion, STATE_SCHEMA_VERSION);
  assert.equal(r.state.health, "unknown");
  assert.equal(r.state.connectionChoice, "unset"); // old profile had no explicit choice field
});

test("connectionMode: proxy-active only when healthy AND webRtc verified", () => {
  const base = parseStoredState(
    { connectionChoice: "proxy", killSwitch: false, proxyEnabled: true, proxy: socks },
    true
  ).state;
  assert.equal(connectionMode({ ...base, health: "healthy", webRtcControlFailed: false }), "proxy-active");
  assert.equal(connectionMode({ ...base, health: "healthy", webRtcControlFailed: true }), "proxy-blocked");
  assert.equal(connectionMode({ ...base, health: "failing", webRtcControlFailed: false }), "proxy-blocked");
});
