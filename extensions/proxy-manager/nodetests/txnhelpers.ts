// SPDX-License-Identifier: MPL-2.0
// Shared controllable browser mock for the OBT4-06 transactional-persistence
// tests. Kept in nodetests/ (not a test file itself: it defines no node:test
// cases, so the runner treats it as a helper module imported by the *.nodetest.ts
// files). Each test FILE runs in its own process (verified), so the background
// module boots fresh per file — these helpers just shape storage behavior.
import type { WelcomeRoot } from "../src/welcome.js";

export const tick = (): Promise<void> => new Promise((r) => setTimeout(() => r(), 0));

export interface MockCtl {
  store: Record<string, unknown>;
  /** When set, the NEXT storage.local.set rejects with this error (then clears). */
  failNextSet: Error | null;
  /** Gate the FIRST storage.local.get: it stays pending until released. */
  gateInitialGet: boolean;
  releaseInitialGet: (() => void) | null;
  setCount: number;
}

export function installMock(): MockCtl {
  const ctl: MockCtl = {
    store: {},
    failNextSet: null,
    gateInitialGet: false,
    releaseInitialGet: null,
    setCount: 0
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
