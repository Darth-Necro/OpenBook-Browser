// SPDX-License-Identifier: MPL-2.0
// Track C / proxy F4: a probe-health write that does not land must not be
// displayed as "protected" while routing (which also needs the acknowledged
// state to allow) blocks.
import test from "node:test";
import assert from "node:assert/strict";
import { mockWithWebrtc, settle, P } from "./statehelpers.js";

const { mock } = mockWithWebrtc();
// eslint-disable-next-line @typescript-eslint/no-explicit-any
let mod: any;

test("F4: a probe-health write that fails is not displayed as 'protected' while routing blocks", async () => {
  mod = await import("../src/background.js");
  await settle();
  const b = (globalThis as unknown as { browser: { storage: { local: { set: (o: Record<string, unknown>) => Promise<void> } } } }).browser;
  const real = b.storage.local.set;
  b.storage.local.set = async (o) => {
    if ((o["proxyManagerState"] as { health?: string } | undefined)?.health === "healthy") throw new Error("QuotaExceeded");
    return real(o);
  };
  assert.equal((await mod.handleMessage({ cmd: "setProxy", proxy: P, proxyEnabled: true })).ok, true);
  await settle();
  const r = await mod.handleMessage({ cmd: "probeNow" });
  await settle();
  const g = await mod.handleMessage({ cmd: "getState" });
  assert.equal(mod.wouldCancel(), true, "acknowledged state is not healthy: routing blocks");
  assert.equal(g.status, "blocked", "the status shown must match the block");
  assert.equal(r.status, "blocked");
  assert.notEqual(mod.getState().health, "healthy", "an unpersisted health must not be reported");
  b.storage.local.set = real;
});
