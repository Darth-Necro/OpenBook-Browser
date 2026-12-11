// SPDX-License-Identifier: MPL-2.0
// Track C regression helpers: the shared controllable browser mock plus a
// WebRTC mock whose readback follows what the extension SET (so a certified
// proxy profile can actually be reached), and a "restart" that re-runs the
// real loader against what was persisted. Helper module: defines no tests.
import { installMock, tick, type MockCtl } from "./txnhelpers.js";
import { parseStoredState } from "../src/statestore.js";

export { tick };
export const settle = async (): Promise<void> => { for (let i = 0; i < 12; i++) await tick(); };

export const P = { type: "socks" as const, host: "10.0.0.1", port: 1080, proxyDNS: true, checkUrl: "https://check.example/ok" };
export const P2 = { type: "socks" as const, host: "10.0.0.2", port: 1080, proxyDNS: true, checkUrl: "https://check2.example/ok" };
export const page = { url: "https://example.test/", tabId: 7 };

export interface WebRtcMock {
  /** The EFFECTIVE value: changes when (and only when) a set() succeeds and is not overridden. */
  value: boolean;
  sets: boolean[];
  /** When set, set() rejects (control API rejection). */
  setError: Error | null;
  /** When true, set() resolves but a competing controller pins the effective value. */
  pinned: boolean;
  /** Every set() attempt, including rejected/pinned ones. */
  attempts: boolean[];
}

export function mockWithWebrtc(): { mock: MockCtl; wr: WebRtcMock } {
  const mock = installMock();
  const wr: WebRtcMock = { value: true, sets: [], setError: null, pinned: false, attempts: [] };
  const b = (globalThis as unknown as { browser: { privacy: { network: { peerConnectionEnabled: Record<string, unknown> } } } }).browser;
  b.privacy.network.peerConnectionEnabled["set"] = async ({ value }: { value: boolean }) => {
    wr.attempts.push(value);
    if (wr.setError) throw wr.setError;
    wr.sets.push(value);
    if (!wr.pinned) wr.value = value;
    return true;
  };
  b.privacy.network.peerConnectionEnabled["get"] = async () => ({
    value: wr.value,
    levelOfControl: "controlled_by_this_extension"
  });
  return { mock, wr };
}

/** The route a page request takes through BOTH registered callbacks, together. */
export function routeOf(mock: MockCtl): { cancel: boolean; proxy: string } {
  const c = mock.onBeforeRequest!(page).cancel;
  const p = mock.onProxyRequest!(page);
  const desc = p.type === "direct" ? "direct" : `${p.type}://${p.host}:${p.port}`;
  return { cancel: c, proxy: desc };
}

/** True when a request would egress under the user's own IP (no proxy, not cancelled and not blackholed). */
export function leaksDirect(mock: MockCtl): boolean {
  const r = routeOf(mock);
  return r.proxy === "direct";
}

/** Probe fetches succeed only for URLs under one of the given check URLs. */
export function probeOnlyOk(mock: MockCtl, okPrefixes: string[]): void {
  (globalThis as unknown as { fetch: unknown }).fetch = async (url: string) => {
    mock.fetched.push(url);
    if (mock.gateFetch) await new Promise<void>((res) => { mock.gatedFetches.push({ url, resolve: res }); });
    return { ok: okPrefixes.some((p) => url.startsWith(p)) };
  };
}

/** What a restart would make of the persisted record (the REAL loader). */
export function reloaded(mock: MockCtl): ReturnType<typeof parseStoredState> {
  const rec = mock.store["proxyManagerState"];
  return parseStoredState(rec, rec !== undefined);
}
