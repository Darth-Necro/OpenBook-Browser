// SPDX-License-Identifier: MPL-2.0
// Track C / proxy F6 (read-failure half): when the stored state could not be READ,
// the in-memory default is not the user's config. A lone kill-switch toggle would
// persist that default over the unreadable-but-present record, so it is refused;
// the user can still re-choose explicitly.
import test from "node:test";
import assert from "node:assert/strict";
import { mockWithWebrtc, settle, P } from "./statehelpers.js";

const { mock } = mockWithWebrtc();
const seed = { schemaVersion: 2, connectionChoice: "proxy", proxyEnabled: true, proxy: P, killSwitch: true };
mock.store["proxyManagerState"] = seed;
(globalThis as unknown as { browser: { storage: { local: { get: unknown } } } }).browser.storage.local.get =
  async () => { throw new Error("disk read error"); };

test("F6: after a failed load, setKillSwitch does not overwrite the unreadable stored record", async () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const mod: any = await import("../src/background.js");
  await settle();
  assert.equal(mod.isInitialized(), true);
  const before = mock.setCount;
  const r = await mod.handleMessage({ cmd: "setKillSwitch", killSwitch: false });
  assert.equal(r.ok, false);
  assert.equal(r.error, "storage-unreadable");
  assert.equal(mock.setCount, before);
  assert.deepEqual(mock.store["proxyManagerState"], seed);
  assert.equal(mod.wouldCancel(), true, "still blocked");
  assert.equal(r.corrupt, true);
});
