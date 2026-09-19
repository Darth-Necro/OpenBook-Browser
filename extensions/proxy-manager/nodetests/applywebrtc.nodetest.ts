// SPDX-License-Identifier: MPL-2.0
// R4-04 tests for applyWebRtcPolicy readback semantics (false-return, rejection,
// competing controller, API disappearance). Uses a mock global `browser`.
import test from "node:test";
import assert from "node:assert/strict";
import { applyWebRtcPolicy } from "../src/leakcontrols.js";

const DISABLE = { peerConnectionEnabled: false, webRTCIPHandlingPolicy: "disable_non_proxied_udp" as const };

type SetFn = (d: { value: boolean }) => Promise<boolean>;
type GetFn = (d: Record<string, never>) => Promise<{ value: boolean; levelOfControl: string }>;

function mockBrowser(opts: { set: SetFn; get: GetFn; withHandlingPolicy?: boolean }) {
  const net: Record<string, unknown> = {
    peerConnectionEnabled: { set: opts.set, get: opts.get }
  };
  if (opts.withHandlingPolicy !== false) {
    net["webRTCIPHandlingPolicy"] = {
      set: async (_d: { value: string }) => undefined,
      get: async () => ({ value: "disable_non_proxied_udp", levelOfControl: "controlled_by_this_extension" })
    };
  }
  (globalThis as unknown as { browser: unknown }).browser = { privacy: { network: net } };
}

test("set() true => verified ok", async () => {
  mockBrowser({ set: async () => true, get: async () => ({ value: false, levelOfControl: "controlled_by_this_extension" }) });
  assert.equal(await applyWebRtcPolicy(DISABLE), true);
});

test("set() false but effective value matches => verified ok", async () => {
  mockBrowser({ set: async () => false, get: async () => ({ value: false, levelOfControl: "controlled_by_this_extension" }) });
  assert.equal(await applyWebRtcPolicy(DISABLE), true);
});

test("set() false and effective value MISMATCHES => NOT ok", async () => {
  mockBrowser({ set: async () => false, get: async () => ({ value: true, levelOfControl: "controlled_by_this_extension" }) });
  assert.equal(await applyWebRtcPolicy(DISABLE), false);
});

test("set() rejects, readback mismatches => NOT ok", async () => {
  mockBrowser({ set: async () => { throw new Error("denied"); }, get: async () => ({ value: true, levelOfControl: "controlled_by_this_extension" }) });
  assert.equal(await applyWebRtcPolicy(DISABLE), false);
});

test("competing controller controls it with an UNSAFE value => NOT ok", async () => {
  mockBrowser({ set: async () => false, get: async () => ({ value: true, levelOfControl: "controlled_by_other_extensions" }) });
  assert.equal(await applyWebRtcPolicy(DISABLE), false);
});

test("competing controller controls it with a SAFE value => ok", async () => {
  mockBrowser({ set: async () => false, get: async () => ({ value: false, levelOfControl: "controlled_by_other_extensions" }) });
  assert.equal(await applyWebRtcPolicy(DISABLE), true);
});

test("API disappearance (get throws) => NOT ok", async () => {
  mockBrowser({ set: async () => { throw new Error("gone"); }, get: async () => { throw new Error("no such API"); } });
  assert.equal(await applyWebRtcPolicy(DISABLE), false);
});
