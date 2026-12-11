// SPDX-License-Identifier: MPL-2.0
// Stream G2b: a MORE FAITHFUL browser fake than txnhelpers/statehelpers, built
// from what Firefox 162 was OBSERVED to do in the real-browser run:
//
//   * storage.local keeps structured-clone / JSON-roundtrip copies: what a
//     caller later reads back is never the object it wrote (no aliasing) and
//     `undefined` properties do not survive.
//   * privacy.network.peerConnectionEnabled / webRTCIPHandlingPolicy:
//       - the effective value changes only when set() succeeds,
//       - levelOfControl moves "controllable_by_this_extension" ->
//         "controlled_by_this_extension" once this extension has set a value,
//       - onChange is dispatched ASYNCHRONOUSLY after EVERY successful set(),
//         including a set() that did not change the value. (Observed: with a
//         listener that re-applies on every event, one setProxy produced 19033
//         apply calls in ~25 s.)
//   * a competing controller can be simulated by pin().
// Helper module: defines no tests.
import { installMock, tick, type MockCtl } from "./txnhelpers.js";

export interface FaithfulWebRtc {
  peerValue: boolean;
  handlingValue: string;
  level: "controllable_by_this_extension" | "controlled_by_this_extension" | "controlled_by_other_extensions";
  peerSets: boolean[];
  handlingSets: string[];
  /** Every onChange event delivered to the extension's listener. */
  events: Array<{ value: boolean; levelOfControl: string }>;
  /** When false the asynchronous onChange echo of our own set() is not delivered (isolates a stale-result test). */
  echo: boolean;
  /** Simulate another controller taking over with a value. */
  pin(value: boolean): void;
}

export function faithfulBrowser(seed?: Record<string, unknown>): { mock: MockCtl; fw: FaithfulWebRtc } {
  const mock = installMock();
  const b = (globalThis as unknown as { browser: Record<string, any> }).browser; // eslint-disable-line @typescript-eslint/no-explicit-any
  const disk: Record<string, string> = {};
  b["storage"].local.get = async (key: string) => {
    await tick();
    return key in disk ? { [key]: JSON.parse(disk[key]!) } : {};
  };
  const land = (obj: Record<string, unknown>): void => {
    for (const [k, v] of Object.entries(obj)) disk[k] = JSON.stringify(v);
    mock.store = Object.fromEntries(Object.entries(disk).map(([k, v]) => [k, JSON.parse(v)]));
  };
  b["storage"].local.set = async (obj: Record<string, unknown>) => {
    mock.setCount++;
    // The controls of the shared mock still work on this storage: failNextSet
    // rejects the next write, gateSets holds every write until a test settles it
    // (a held write lands with the bytes it carried, like a slow disk).
    if (mock.failNextSet) {
      const e = mock.failNextSet;
      mock.failNextSet = null;
      throw e;
    }
    if (mock.gateSets) {
      const snapshot = JSON.parse(JSON.stringify(obj)) as Record<string, unknown>;
      await new Promise<void>((res, rej) => {
        mock.gatedSets.push({
          obj: snapshot,
          resolve: () => { land(snapshot); res(); },
          reject: (err: Error) => rej(err)
        });
      });
      return;
    }
    await tick();
    land(obj);
  };
  // Seed the persisted records the way a previous run left them (JSON-roundtrip).
  if (seed !== undefined) land(seed);
  const fw: FaithfulWebRtc = {
    peerValue: true,
    handlingValue: "default",
    level: "controllable_by_this_extension",
    peerSets: [],
    handlingSets: [],
    events: [],
    echo: true,
    pin(value: boolean) {
      fw.level = "controlled_by_other_extensions";
      fw.peerValue = value;
      deliver();
    }
  };
  const deliver = (): void => {
    if (!fw.echo) return;
    setTimeout(() => {
      const ev = { value: fw.peerValue, levelOfControl: fw.level };
      fw.events.push(ev);
      mock.onWebRtcChange?.(ev);
    }, 0);
  };
  const net = b["privacy"].network;
  net.peerConnectionEnabled.set = async ({ value }: { value: boolean }): Promise<boolean> => {
    await tick();
    if (fw.level === "controlled_by_other_extensions") return false;
    fw.peerSets.push(value);
    fw.peerValue = value;
    fw.level = "controlled_by_this_extension";
    deliver(); // fires even when the value did not change
    return true;
  };
  net.peerConnectionEnabled.get = async () => {
    await tick();
    return { value: fw.peerValue, levelOfControl: fw.level };
  };
  net.webRTCIPHandlingPolicy = {
    set: async ({ value }: { value: string }): Promise<void> => {
      await tick();
      fw.handlingSets.push(value);
      fw.handlingValue = value;
    },
    get: async () => {
      await tick();
      return { value: fw.handlingValue, levelOfControl: "controlled_by_this_extension" };
    }
  };
  return { mock, fw };
}

/**
 * Hold the effective-value write: peerConnectionEnabled.set parks until
 * released (a slow control API). Wrap AFTER faithfulBrowser().
 */
export function holdPeerSets(): { release(): void; held(): number } {
  const b = (globalThis as unknown as { browser: Record<string, any> }).browser; // eslint-disable-line @typescript-eslint/no-explicit-any
  const net = b["privacy"].network.peerConnectionEnabled;
  const orig = net.set;
  const waiting: Array<() => void> = [];
  let on = true;
  net.set = async (a: { value: boolean }): Promise<boolean> => {
    if (on) await new Promise<void>((r) => waiting.push(r));
    return orig(a);
  };
  return {
    release() { on = false; waiting.splice(0).forEach((r) => r()); },
    held: () => waiting.length
  };
}
