// SPDX-License-Identifier: MPL-2.0
// Shared controllable browser mock for the OBT4-06 transactional-persistence
// tests. Kept in nodetests/ (not a test file itself: it defines no node:test
// cases, so the runner treats it as a helper module imported by the *.nodetest.ts
// files). Each test FILE runs in its own process (verified), so the background
// module boots fresh per file — these helpers just shape storage behavior.
import type { WelcomeRoot } from "../src/welcome.js";

export const tick = (): Promise<void> => new Promise((r) => setTimeout(() => r(), 0));

/** A single storage.local.set held open by gateSets, awaiting a verdict. */
export interface GatedSet {
  /** The value the set() was asked to persist. */
  obj: Record<string, unknown>;
  /** Resolve the set() successfully (commits obj into the store). */
  resolve: () => void;
  /** Reject the set() with err (leaves the store untouched). */
  reject: (err: Error) => void;
}

export interface MockCtl {
  store: Record<string, unknown>;
  /** When set, the NEXT storage.local.set rejects with this error (then clears). */
  failNextSet: Error | null;
  /** Gate the FIRST storage.local.get: it stays pending until released. */
  gateInitialGet: boolean;
  releaseInitialGet: (() => void) | null;
  setCount: number;
  /**
   * When true, EVERY storage.local.set is held pending and pushed onto
   * `gatedSets` instead of resolving. The test then resolves/rejects each in a
   * chosen order to model both-writes-fail-in-each-order + obsolete-write races
   * (T5-03). failNextSet still short-circuits (rejects immediately) if set.
   */
  gateSets: boolean;
  gatedSets: GatedSet[];
}

export function installMock(): MockCtl {
  const ctl: MockCtl = {
    store: {},
    failNextSet: null,
    gateInitialGet: false,
    releaseInitialGet: null,
    setCount: 0,
    gateSets: false,
    gatedSets: []
  };
  const noop = (): undefined => undefined;
  let firstGet = true;
  (globalThis as unknown as { browser: unknown }).browser = {
    runtime: { id: "proxy-manager@openbook.browser", onMessage: { addListener: noop } },
    storage: {
      local: {
        async get(key: string) {
          const isFirst = firstGet;
          firstGet = false;
          // Snapshot the value AT READ-START. A gated first read therefore
          // returns the state as it was when startup began — even if a mutation
          // commits (via set) while the read is parked. This is what makes the
          // OBT4-06B "stale initial read" real: the resolved value is old.
          const snapshot = key in ctl.store ? { [key]: ctl.store[key] } : {};
          if (isFirst && ctl.gateInitialGet) {
            await new Promise<void>((res) => { ctl.releaseInitialGet = res; });
          }
          return snapshot;
        },
        async set(obj: Record<string, unknown>) {
          ctl.setCount++;
          if (ctl.failNextSet) {
            const e = ctl.failNextSet;
            ctl.failNextSet = null;
            throw e;
          }
          if (ctl.gateSets) {
            // Deep-copy the write so a later resolve commits a SNAPSHOT of what
            // this set() was asked to persist — modeling a disk write that
            // lands with the bytes it carried, regardless of later in-memory
            // mutations (obsolete-write-overwrite ordering, T5-03).
            const snapshot = JSON.parse(JSON.stringify(obj)) as Record<string, unknown>;
            await new Promise<void>((res, rej) => {
              ctl.gatedSets.push({
                obj: snapshot,
                resolve: () => { Object.assign(ctl.store, snapshot); res(); },
                reject: (err: Error) => rej(err)
              });
            });
            return;
          }
          Object.assign(ctl.store, obj);
        }
      }
    },
    privacy: {
      network: {
        peerConnectionEnabled: {
          set: async (): Promise<boolean> => true,
          get: async () => ({ value: false, levelOfControl: "controlled_by_this_extension" }),
          onChange: { addListener: noop }
        }
      }
    },
    webRequest: { onBeforeRequest: { addListener: noop } },
    proxy: { onRequest: { addListener: noop } }
  };
  (globalThis as unknown as { fetch: unknown }).fetch = async () => ({ ok: true });
  return ctl;
}

export class FakeButton {
  handler: (() => void) | null = null;
  addEventListener(_t: "click", cb: () => void): void { this.handler = cb; }
  click(): void { this.handler?.(); }
}

/** A welcome root whose start/configure buttons are independent FakeButtons. */
export function fakeRoot(): { root: WelcomeRoot; start: FakeButton; configure: FakeButton } {
  const start = new FakeButton();
  const configure = new FakeButton();
  const root: WelcomeRoot = {
    getButton: (id) => (id === "start-browsing" ? start : configure)
  };
  return { root, start, configure };
}
