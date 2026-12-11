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

test("review #1: a stored kill switch under the explicit normal choice survives reload", () => {
  const r = parseStoredState(
    { schemaVersion: 2, connectionChoice: "normal", proxyEnabled: false, proxy: null, killSwitch: true },
    true
  );
  assert.equal(r.corrupt, false);
  assert.equal(r.state.connectionChoice, "normal");
  assert.equal(r.state.killSwitch, true, "the user's saved kill switch must not be silently disabled");
  // Merge note: main labelled this "config-error"; the proxy-state contract (ADR-0042) names a
  // saved kill switch "blocked" (an intentional user state, not a configuration fault). Both
  // agree on the security property asserted here: it is NOT "normal"/direct.
  assert.equal(connectionMode(r.state, r.corrupt), "blocked", "no proxy + kill switch blocks, not direct");
});

test("review #1: a legacy normal record with no killSwitch key still means direct", () => {
  const r = parseStoredState({ connectionChoice: "normal", proxyEnabled: false, proxy: null }, true);
  assert.equal(r.corrupt, false);
  assert.equal(r.state.killSwitch, false);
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

// --- T2-03 strict-validation regressions (auditor-reproduced) ----------------
function assertBlockedNotDirect(r: ReturnType<typeof parseStoredState>, label: string): void {
  assert.equal(r.corrupt, true, `${label}: must be corrupt`);
  assert.equal(r.state.killSwitch, true, `${label}: must fail closed (killSwitch on)`);
  assert.equal(r.state.proxyEnabled, false, `${label}: no proxy enabled`);
  // decideRequest would block (never allow-direct).
  assert.equal(connectionMode(r.state, r.corrupt), "config-error", `${label}: mode config-error`);
}

test("T2-03: proxyEnabled true with MISSING proxy + killSwitch false => blocked, not direct", () => {
  assertBlockedNotDirect(
    parseStoredState({ proxyEnabled: true, killSwitch: false }, true),
    "enabled-without-proxy"
  );
});

test("T2-03: non-boolean proxyEnabled ('yes') + killSwitch false => blocked, not direct", () => {
  assertBlockedNotDirect(
    parseStoredState({ proxyEnabled: "yes", killSwitch: false }, true),
    "nonboolean-proxyEnabled"
  );
});

test("T2-03: unknown schemaVersion + invalid connectionChoice + killSwitch false => blocked", () => {
  assertBlockedNotDirect(
    parseStoredState({ schemaVersion: 99, connectionChoice: "weird", killSwitch: false }, true),
    "unknown-schema+bad-choice"
  );
});

test("T2-03: non-boolean killSwitch => corrupt (not silently coerced)", () => {
  assertBlockedNotDirect(
    parseStoredState({ connectionChoice: "normal", killSwitch: "false" }, true),
    "nonboolean-killSwitch"
  );
});

test("T2-03: choice 'normal' but proxyEnabled true => inconsistent => blocked", () => {
  assertBlockedNotDirect(
    parseStoredState({ connectionChoice: "normal", proxyEnabled: true, killSwitch: false,
                       proxy: { type: "socks", host: "127.0.0.1", port: 9050, proxyDNS: true } }, true),
    "choice-normal-inconsistent"
  );
});

test("T2-03: only an explicit, coherent 'normal' record yields direct", () => {
  const r = parseStoredState({ schemaVersion: 2, connectionChoice: "normal", proxyEnabled: false,
                               proxy: null, killSwitch: false }, true);
  assert.equal(r.corrupt, false);
  assert.equal(r.state.killSwitch, false);
  assert.equal(connectionMode(r.state, r.corrupt), "normal");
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
