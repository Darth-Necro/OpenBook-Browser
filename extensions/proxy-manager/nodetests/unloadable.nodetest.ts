// SPDX-License-Identifier: MPL-2.0
// Track C / proxy F2: the write-side validator is the loader's own rules, and the
// WebRTC policy helper that backs "stricter of live and acknowledged".
import test from "node:test";
import assert from "node:assert/strict";
import { unloadableReason } from "../src/statestore.js";
import { stricterWebRtcPolicy, webrtcPolicyFor } from "../src/leakcontrols.js";
import { DEFAULT_STATE, type ProxyManagerState } from "../src/types.js";

const P = { type: "socks" as const, host: "10.0.0.1", port: 1080, proxyDNS: true };
const s = (o: Partial<ProxyManagerState>): ProxyManagerState => ({ ...DEFAULT_STATE, ...o });

test("states the loader would reject or alter are unloadable", () => {
  assert.notEqual(unloadableReason(s({ connectionChoice: "normal", proxy: P, proxyEnabled: true, killSwitch: false })), null);
  assert.notEqual(unloadableReason(s({ connectionChoice: "proxy", proxyEnabled: true, proxy: null })), null);
  assert.notEqual(unloadableReason(s({ proxyEnabled: true, proxy: null })), null);
  assert.notEqual(unloadableReason(s({ connectionChoice: "unset", killSwitch: false })), null, "loader forces the kill switch on");
  assert.notEqual(unloadableReason(s({ connectionChoice: "proxy", proxy: P, proxyEnabled: false, killSwitch: false })), null, "paused must block");
  assert.notEqual(unloadableReason(s({ connectionChoice: "proxy", proxy: { ...P, port: 0 }, proxyEnabled: true })), null);
});

test("coherent states are loadable", () => {
  assert.equal(unloadableReason(s({})), null);
  assert.equal(unloadableReason(s({ connectionChoice: "normal", killSwitch: false })), null);
  assert.equal(unloadableReason(s({ connectionChoice: "normal", killSwitch: true })), null);
  assert.equal(unloadableReason(s({ connectionChoice: "normal", killSwitch: false, proxy: P })), null);
  assert.equal(unloadableReason(s({ connectionChoice: "proxy", proxy: P, proxyEnabled: true, killSwitch: false })), null);
  assert.equal(unloadableReason(s({ connectionChoice: "proxy", proxy: P, proxyEnabled: false, killSwitch: true })), null);
});

test("stricterWebRtcPolicy: peer connections stay enabled only if BOTH policies allow them", () => {
  const lax = webrtcPolicyFor(s({ connectionChoice: "normal", killSwitch: false }));
  const strict = webrtcPolicyFor(s({ connectionChoice: "proxy", proxy: P, proxyEnabled: true }));
  assert.equal(lax.peerConnectionEnabled, true);
  assert.equal(strict.peerConnectionEnabled, false);
  assert.equal(stricterWebRtcPolicy(lax, strict).peerConnectionEnabled, false);
  assert.equal(stricterWebRtcPolicy(strict, lax).peerConnectionEnabled, false);
  assert.equal(stricterWebRtcPolicy(lax, lax).peerConnectionEnabled, true);
});
