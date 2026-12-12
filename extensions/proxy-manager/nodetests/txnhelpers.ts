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

/** A request as the browser hands it to the two registered routing callbacks. */
export interface ReqDetails {
  url: string;
  tabId: number;
}
/** The subset of Firefox proxy info the handler emits. */
export interface ProxyInfoLike {
  type: string;
  host?: string;
  port?: number;
  proxyDNS?: boolean;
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

  // --- The ACTUAL callbacks background.ts registers (OB6-03 / OB6-04) -------
  // The production entry points. Regressions drive THESE, not helpers: the
  // whole OB6-03 defect was that the two callbacks disagreed about one request.
  /** The real webRequest.onBeforeRequest blocking listener. */
  onBeforeRequest: ((d: ReqDetails) => { cancel: boolean }) | null;
  /** The real proxy.onRequest handler. */
  onProxyRequest: ((d: ReqDetails) => ProxyInfoLike) | null;
  /** The real privacy.network.peerConnectionEnabled.onChange drift listener. */
  onWebRtcChange: ((d: { value: boolean; levelOfControl: string }) => void) | null;

  // --- Controllable leak-control / probe surfaces ---------------------------
  /** Effective peerConnectionEnabled value peerConnectionEnabled.get() reports. */
  webrtcEffective: boolean;
  /** levelOfControl peerConnectionEnabled.get() reports. */
  webrtcLevelOfControl: string;
  /** When set, peerConnectionEnabled.set AND .get throw it (API failure). */
  webrtcApiError: Error | null;
  /** Probe fetch result (`ok`), used when fetchError is null. */
  fetchOk: boolean;
  /** When set, the probe fetch rejects with it. */
  fetchError: Error | null;
  /**
   * When true, the probe fetch is held pending and pushed onto `gatedFetches`
   * so a test can land an OBSOLETE probe after the configuration changed.
   */
  gateFetch: boolean;
  gatedFetches: Array<{ url: string; resolve: () => void }>;
  /** Every URL the probe fetched, in order. */
  fetched: string[];

  // --- Browser-level proxy setting (ADR-0058) -------------------------------
  /**
   * The EFFECTIVE browser.proxy.settings value. Starts as the start-up block
   * AutoConfig ships (manual SOCKS5 127.0.0.1:9, remote DNS): what the browser
   * reports on every launch.
   */
  proxySettings: Record<string, unknown>;
  /** When set, proxy.settings.set throws it (e.g. no private-windows permission). */
  proxySettingsSetError: Error | null;
  /** When true, proxy.settings.set resolves but changes nothing. */
  proxySettingsSetIgnored: boolean;
  /** When set, proxy.settings.get throws it. */
  proxySettingsGetError: Error | null;
  /** Every value proxy.settings.set was asked for, in order. */
  proxySettingsSets: Array<Record<string, unknown>>;

  // --- Tabs (welcome page, start-up replay) ---------------------------------
  /** Tabs browser.tabs.query reports. */
  tabs: Array<{ id: number; url?: string; discarded?: boolean }>;
  /** Every browser.tabs.create url, in order. */
  tabCreates: string[];
  /** Every browser.tabs.update(tabId, {url}), in order. */
  tabUpdates: Array<{ tabId: number; url: string }>;
  /** Every browser.tabs.reload(tabId), in order. */
  tabReloads: number[];
}

/** What browser.proxy.settings.get() reports on a fresh OpenBook launch. */
export const STARTUP_BLOCK = {
  proxyType: "manual", socks: "127.0.0.1:9", socksVersion: 5, proxyDNS: true,
  http: "", ssl: "", passthrough: "", autoConfigUrl: "", httpProxyAll: false, autoLogin: false
};

export function installMock(): MockCtl {
  const ctl: MockCtl = {
    store: {},
    failNextSet: null,
    gateInitialGet: false,
    releaseInitialGet: null,
    setCount: 0,
    gateSets: false,
    gatedSets: [],
    onBeforeRequest: null,
    onProxyRequest: null,
    onWebRtcChange: null,
    // Defaults reproduce the original fixed mock exactly (set resolves, the
    // effective value reads back false) so the pre-existing suites are unchanged.
    webrtcEffective: false,
    webrtcLevelOfControl: "controlled_by_this_extension",
    webrtcApiError: null,
    fetchOk: true,
    fetchError: null,
    gateFetch: false,
    gatedFetches: [],
    fetched: [],
    proxySettings: { ...STARTUP_BLOCK },
    proxySettingsSetError: null,
    proxySettingsSetIgnored: false,
    proxySettingsGetError: null,
    proxySettingsSets: [],
    tabs: [],
    tabCreates: [],
    tabUpdates: [],
    tabReloads: []
  };
  const noop = (): undefined => undefined;
  let firstGet = true;
  (globalThis as unknown as { browser: unknown }).browser = {
    runtime: {
      id: "proxy-manager@openbook.browser",
      onMessage: { addListener: noop },
      getURL: (path: string) => `moz-extension://test/${path}`
    },
    tabs: {
      create: async (d: { url: string }) => { ctl.tabCreates.push(d.url); return {}; },
      update: async (tabId: number, d: { url: string }) => { ctl.tabUpdates.push({ tabId, url: d.url }); return {}; },
      reload: async (tabId: number) => { ctl.tabReloads.push(tabId); },
      query: async () => ctl.tabs.map((t) => ({ ...t }))
    },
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
          set: async (): Promise<boolean> => {
            if (ctl.webrtcApiError) throw ctl.webrtcApiError;
            return true;
          },
          get: async () => {
            if (ctl.webrtcApiError) throw ctl.webrtcApiError;
            return { value: ctl.webrtcEffective, levelOfControl: ctl.webrtcLevelOfControl };
          },
          // Capture the drift listener so a test can fire the REAL registered
          // callback instead of poking the controller directly.
          onChange: {
            addListener(cb: (d: { value: boolean; levelOfControl: string }) => void) {
              ctl.onWebRtcChange = cb;
            }
          }
        }
      }
    },
    webRequest: {
      onBeforeRequest: {
        addListener(cb: (d: ReqDetails) => { cancel: boolean }) {
          ctl.onBeforeRequest = cb;
        }
      }
    },
    proxy: {
      onRequest: {
        addListener(cb: (d: ReqDetails) => ProxyInfoLike) {
          ctl.onProxyRequest = cb;
        }
      },
      // Models Firefox: "none" keeps the other prefs at their (start-up block)
      // defaults and only changes the type; a manual value replaces them.
      settings: {
        async set(details: { value: Record<string, unknown> }): Promise<boolean> {
          ctl.proxySettingsSets.push({ ...details.value });
          if (ctl.proxySettingsSetError) throw ctl.proxySettingsSetError;
          if (ctl.proxySettingsSetIgnored) return false;
          ctl.proxySettings = { ...STARTUP_BLOCK, ...details.value };
          return true;
        },
        async get(): Promise<{ value: Record<string, unknown>; levelOfControl: string }> {
          if (ctl.proxySettingsGetError) throw ctl.proxySettingsGetError;
          // Observed in the real browser: not_controllable for the whole
          // setting because socks_remote_dns is locked; the value is what counts.
          return { value: { ...ctl.proxySettings }, levelOfControl: "not_controllable" };
        }
      }
    }
  };
  (globalThis as unknown as { fetch: unknown }).fetch = async (url: string) => {
    ctl.fetched.push(url);
    if (ctl.gateFetch) {
      await new Promise<void>((res) => { ctl.gatedFetches.push({ url, resolve: res }); });
    }
    if (ctl.fetchError) throw ctl.fetchError;
    return { ok: ctl.fetchOk };
  };
  return ctl;
}

/**
 * TEST TEARDOWN: release every still-held gated write/fetch and stop gating.
 *
 * A gated window is entered by setting `gateSets`/`gateFetch`; if an assertion
 * inside that window FAILS, the un-gating line never runs and every later test
 * in the file deadlocks awaiting a write that is never released — which hides
 * the remaining failures behind a timeout. Tests therefore call this from a
 * `finally`, so a failing regression reports ALL of its failures.
 *
 * Held writes are REJECTED (not resolved): teardown must never hand the code
 * under test a successful durable write it did not earn.
 */
export function drainGates(ctl: MockCtl): void {
  ctl.gateSets = false;
  ctl.gateFetch = false;
  while (ctl.gatedSets.length > 0) {
    ctl.gatedSets.shift()!.reject(new Error("test-teardown"));
  }
  while (ctl.gatedFetches.length > 0) {
    ctl.gatedFetches.shift()!.resolve();
  }
}

/** A page request as the browser would deliver it to both callbacks. */
export function pageRequest(url = "https://example.test/page"): ReqDetails {
  return { url, tabId: 7 };
}

/**
 * Browser-initiated traffic (OCSP / cert fetches): tabId -1, and — the reason
 * OB6-03 matters — it reaches proxy.onRequest WITHOUT passing through the
 * extension's webRequest.onBeforeRequest, so `{type:"direct"}` here egresses on
 * the user's real IP even while the blocking listener is cancelling page loads.
 */
export function browserRequest(url = "http://ocsp.test/"): ReqDetails {
  return { url, tabId: -1 };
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
