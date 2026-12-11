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

export interface WebRtcMock { value: boolean; sets: boolean[] }

export function mockWithWebrtc(): { mock: MockCtl; wr: WebRtcMock } {
  const mock = installMock();
  const wr: WebRtcMock = { value: true, sets: [] };
  const b = (globalThis as unknown as { browser: { privacy: { network: { peerConnectionEnabled: Record<string, unknown> } } } }).browser;
  b.privacy.network.peerConnectionEnabled["set"] = async ({ value }: { value: boolean }) => {
    wr.sets.push(value);
    wr.value = value;
    return true;
  };
  b.privacy.network.peerConnectionEnabled["get"] = async () => ({
    value: wr.value,
    levelOfControl: "controlled_by_this_extension"
  });
  return { mock, wr };
}

/** What a restart would make of the persisted record (the REAL loader). */
export function reloaded(mock: MockCtl): ReturnType<typeof parseStoredState> {
  const rec = mock.store["proxyManagerState"];
  return parseStoredState(rec, rec !== undefined);
}
