// SPDX-License-Identifier: MPL-2.0
// Stream A3 / review finding P3 + the legacy-record migration.
//   P3: while the stored record is corrupt (or unreadable) the in-memory state is a
//   fail-closed STAND-IN. A partial setter (setKillSwitch) would write that
//   stand-in over the record (destroying a saved proxy) and, with the kill switch
//   off, open direct. It is refused with a clear reason; an explicit
//   chooseNormal / setProxy replaces the record knowingly and is the way out.
import test from "node:test";
import assert from "node:assert/strict";
import { faithfulBrowser } from "./faithful.js";
import { tick, settle, routeOf, probeOnlyOk, P, reloaded } from "./statehelpers.js";
import { parseStoredState, unloadableReason } from "../src/statestore.js";

const flush = async (): Promise<void> => { for (let i = 0; i < 40; i++) await tick(); };
let boots = 0;
async function bootWith(record: unknown, failGet = false): Promise<{ mod: any; mock: ReturnType<typeof faithfulBrowser>["mock"] }> { // eslint-disable-line @typescript-eslint/no-explicit-any
  const { mock } = faithfulBrowser({ proxyManagerState: record });
  probeOnlyOk(mock, [P.checkUrl]);
  if (failGet) {
    (globalThis as any).browser.storage.local.get = async () => { throw new Error("disk read error"); }; // eslint-disable-line @typescript-eslint/no-explicit-any
  }
  const mod: any = await import(`../src/background.ts?corrupt=${++boots}`); // eslint-disable-line @typescript-eslint/no-explicit-any
  await settle();
  return { mod, mock };
}

// A valid choice ("normal") + a saved proxy + one bad field => corrupt.
const corruptNormal = { schemaVersion: 2, connectionChoice: "normal", proxyEnabled: false, proxy: P, killSwitch: true, health: "bogus" };

test("P3: corrupt record (valid choice normal + saved proxy): setKillSwitch(false) is refused and the record is untouched", async () => {
  const { mod, mock } = await bootWith(corruptNormal);
  assert.equal(mod.getState().killSwitch, true, "stand-in is fail-closed");
  const writes = mock.setCount;
  const r = await mod.handleMessage({ cmd: "setKillSwitch", killSwitch: false });
  await flush();
  assert.equal(r.ok, false);
  assert.equal(r.error, "state-corrupt");
  assert.equal(r.corrupt, true);
  assert.equal(r.status, "corrupt");
  assert.deepEqual(mock.store["proxyManagerState"], corruptNormal, "saved proxy and fields survive");
  assert.equal(mock.setCount, writes, "no write was even attempted");
  assert.equal(routeOf(mock).cancel, true, "still blocked: no direct route");
  assert.equal(mod.getState().killSwitch, true);
});

test("P3: corrupt record with choice 'unset': setKillSwitch(true) does not rewrite the stored record with the stand-in", async () => {
  const seed = { schemaVersion: 2, connectionChoice: "unset", proxyEnabled: true, proxy: P, killSwitch: "yes" };
  const { mod, mock } = await bootWith(seed);
  const writes = mock.setCount;
  const r = await mod.handleMessage({ cmd: "setKillSwitch", killSwitch: true });
  await flush();
  assert.equal(r.ok, false);
  assert.equal(r.error, "state-corrupt");
  assert.deepEqual(mock.store["proxyManagerState"], seed);
  assert.equal(mock.setCount, writes);
});

test("P3: the way out of a corrupt record: chooseNormal replaces it knowingly, then the partial setter works", async () => {
  const { mod, mock } = await bootWith(corruptNormal);
  const r = await mod.handleMessage({ cmd: "chooseNormal" });
  await flush();
  assert.equal(r.ok, true);
  assert.equal(r.corrupt, false);
  const rec = reloaded(mock);
  assert.equal(rec.corrupt, false, "the replacement record loads cleanly");
  assert.equal(rec.state.connectionChoice, "normal");
  assert.equal(routeOf(mock).cancel, false, "explicit normal browsing is direct");
  const ks = await mod.handleMessage({ cmd: "setKillSwitch", killSwitch: true });
  assert.equal(ks.ok, true, "no longer corrupt: the partial setter is accepted again");
  assert.equal(reloaded(mock).state.killSwitch, true);
});

test("P3: the way out of a corrupt record: setProxy replaces it knowingly and routes through the new proxy", async () => {
  const { mod, mock } = await bootWith(corruptNormal);
  const r = await mod.handleMessage({ cmd: "setProxy", proxy: P, proxyEnabled: true });
  await flush();
  assert.equal(r.ok, true);
  assert.equal(r.corrupt, false);
  await mod.handleMessage({ cmd: "probeNow" });
  await flush();
  assert.equal(routeOf(mock).cancel, false);
  assert.equal(routeOf(mock).proxy, `socks://${P.host}:${P.port}`);
  assert.equal((await mod.handleMessage({ cmd: "setKillSwitch", killSwitch: false })).ok, true);
});

test("P3: after an unreadable load, setProxy ends the unreadable state (setKillSwitch is accepted afterwards)", async () => {
  const { mod, mock } = await bootWith(corruptNormal, true);
  assert.equal((await mod.handleMessage({ cmd: "setKillSwitch", killSwitch: false })).error, "storage-unreadable");
  const r = await mod.handleMessage({ cmd: "setProxy", proxy: P, proxyEnabled: true });
  assert.equal(r.ok, true);
  await flush();
  const ks = await mod.handleMessage({ cmd: "setKillSwitch", killSwitch: true });
  assert.equal(ks.ok, true, "the record was replaced knowingly; the loader failure no longer blocks setters");
  assert.equal(reloaded(mock).corrupt, false);
});

test("legacy v1 record with a saved but DISABLED proxy and no connectionChoice keeps the proxy (paused, blocked)", () => {
  for (const killSwitch of [true, false]) {
    const rec = { schemaVersion: 1, proxyEnabled: false, proxy: P, killSwitch };
    const parsed = parseStoredState(rec, true);
    assert.equal(parsed.corrupt, false);
    assert.deepEqual(parsed.state.proxy, P, `proxy config preserved (killSwitch=${killSwitch})`);
    assert.equal(parsed.state.proxyEnabled, false);
    assert.equal(parsed.state.killSwitch, true, "fail closed on routing, never direct");
    assert.equal(parsed.state.connectionChoice, "proxy", "explicit paused state the UI can show and the user can leave");
    assert.equal(unloadableReason(parsed.state), null, "the migrated state round-trips through the loader unchanged");
  }
});

test("legacy v1 saved-disabled proxy: the browser blocks, shows paused, and no derived write destroys the config", async () => {
  const rec = { schemaVersion: 1, proxyEnabled: false, proxy: P, killSwitch: false };
  const { mod, mock } = await bootWith(rec);
  await flush();
  const st = await mod.handleMessage({ cmd: "getState" });
  assert.equal(st.status, "paused");
  assert.equal(routeOf(mock).cancel, true, "blocked, not direct");
  assert.deepEqual(st.state.proxy, P);
  const stored = mock.store["proxyManagerState"] as { proxy?: unknown } | undefined;
  assert.deepEqual(stored?.proxy ?? P, P, "any record written after load still carries the proxy");
  // The user can leave it knowingly in either direction.
  assert.equal((await mod.handleMessage({ cmd: "setProxy", proxy: P, proxyEnabled: true })).ok, true);
});
