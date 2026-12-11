// SPDX-License-Identifier: MPL-2.0
// Track C / proxy F1 at the loader level: a kill switch saved under an explicit
// "normal" choice is an explicit blocked state and must not be weakened by a
// reload. Direct stays reachable only from a coherent normal record whose kill
// switch is off. (A normal record with no killSwitch key is the legacy shape and
// still means direct.)
import test from "node:test";
import assert from "node:assert/strict";
import { parseStoredState } from "../src/statestore.js";
import { decideRequest } from "../src/failclosed.js";

const normal = { schemaVersion: 2, connectionChoice: "normal", proxyEnabled: false, proxy: null };

test("normal + killSwitch:true is preserved (blocked), not reset to direct", () => {
  const r = parseStoredState({ ...normal, killSwitch: true }, true);
  assert.equal(r.corrupt, false);
  assert.equal(r.state.connectionChoice, "normal");
  assert.equal(r.state.killSwitch, true);
  assert.equal(decideRequest(r.state).cancel, true);
});

test("normal + killSwitch:false is still direct; legacy normal without the key is still direct", () => {
  const a = parseStoredState({ ...normal, killSwitch: false }, true);
  assert.equal(decideRequest(a.state).cancel, false);
  const b = parseStoredState({ ...normal }, true);
  assert.equal(b.corrupt, false);
  assert.equal(decideRequest(b.state).cancel, false);
});

test("paused proxy (choice proxy, disabled, config present) keeps the config and ALWAYS blocks", () => {
  const proxy = { type: "socks", host: "10.0.0.1", port: 1080, proxyDNS: true };
  for (const killSwitch of [true, false]) {
    const r = parseStoredState({ schemaVersion: 2, connectionChoice: "proxy", proxyEnabled: false, proxy, killSwitch }, true);
    assert.equal(r.corrupt, false);
    assert.equal(r.state.proxy?.host, "10.0.0.1");
    assert.equal(r.state.killSwitch, true, "never direct from a paused proxy, whatever was stored");
    assert.equal(decideRequest(r.state).cancel, true);
  }
});

test("a saved-but-disabled proxy under normal is kept; an ENABLED proxy under normal is still rejected", () => {
  const proxy = { type: "socks", host: "10.0.0.1", port: 1080, proxyDNS: true };
  const kept = parseStoredState({ ...normal, killSwitch: false, proxy }, true);
  assert.equal(kept.corrupt, false);
  assert.equal(kept.state.proxy?.host, "10.0.0.1");
  assert.equal(kept.state.proxyEnabled, false);
  const bad = parseStoredState({ ...normal, killSwitch: false, proxy, proxyEnabled: true }, true);
  assert.equal(bad.corrupt, true);
  assert.equal(decideRequest(bad.state).cancel, true);
});

test("fuzz: no loaded state allows traffic unless it is a coherent normal choice with the kill switch off", () => {
  const pick = <T,>(xs: T[], i: number): T => xs[i % xs.length]!;
  const proxy = { type: "socks", host: "h", port: 1, proxyDNS: true };
  let n = 0;
  for (let i = 0; i < 4000; i++) {
    const rec = {
      schemaVersion: pick([2, 1, 99, "x"], i),
      connectionChoice: pick(["unset", "normal", "proxy", "weird"], i >> 2),
      proxyEnabled: pick([true, false, "yes"], i >> 4),
      proxy: pick([null, proxy, { type: "direct" }], i >> 6),
      killSwitch: pick([true, false, "no"], i >> 8),
      health: pick(["healthy", "unknown"], i >> 10)
    };
    const r = parseStoredState(rec, true);
    if (!decideRequest(r.state).cancel) {
      n++;
      assert.equal(r.corrupt, false);
      assert.equal(r.state.connectionChoice, "normal", JSON.stringify(rec));
      assert.equal(r.state.killSwitch, false, JSON.stringify(rec));
      assert.equal(rec.killSwitch === true, false, "a saved kill switch must never be weakened: " + JSON.stringify(rec));
    }
  }
  assert.ok(n > 0);
});
