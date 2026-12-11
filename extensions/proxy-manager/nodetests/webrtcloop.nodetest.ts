// SPDX-License-Identifier: MPL-2.0
// Stream G2b / F9. In Firefox 162 the extension's own peerConnectionEnabled.set()
// dispatches onChange (also for an unchanged value). onDrift answered every
// matching event with a new enforcement request, and each request supersedes the
// in-flight one (its result is discarded), so apply -> onChange -> request ->
// apply never terminated, enforcement was never verified, webRtcControlFailed
// stayed true and a healthy proxy stayed blocked (block-webrtc-uncontrolled).
// The earlier mocks never fired onChange from set(), so no test could see it.
import test from "node:test";
import assert from "node:assert/strict";
import { faithfulBrowser } from "./faithful.js";
import { tick, settle, routeOf, probeOnlyOk, P } from "./statehelpers.js";

let boots = 0;
async function boot(): Promise<{ mod: any; mock: ReturnType<typeof faithfulBrowser>["mock"]; fw: ReturnType<typeof faithfulBrowser>["fw"] }> { // eslint-disable-line @typescript-eslint/no-explicit-any
  const { mock, fw } = faithfulBrowser();
  probeOnlyOk(mock, [P.checkUrl]);
  const mod: any = await import(`../src/background.ts?loop=${++boots}`); // eslint-disable-line @typescript-eslint/no-explicit-any
  await settle();
  return { mod, mock, fw };
}
const flush = async (): Promise<void> => { for (let i = 0; i < 60; i++) await tick(); };

test("F9: setProxy settles enforcement; our own onChange events do not livelock it", async () => {
  const { mod, mock, fw } = await boot();
  const r = await mod.handleMessage({ cmd: "setProxy", proxy: P, proxyEnabled: true });
  assert.equal(r.ok, true);
  await flush();
  const st = (await mod.handleMessage({ cmd: "getState" }));
  assert.equal(fw.peerValue, false, "peer connections are disabled");
  assert.equal(fw.handlingValue, "disable_non_proxied_udp");
  assert.ok(fw.peerSets.length <= 4, `set() must not be re-issued by its own events (saw ${fw.peerSets.length})`);
  assert.equal(st.state.webRtcControlFailed, false, "enforcement verified despite the onChange echo");
  assert.equal(st.debug.verifiedCount >= 1, true);
  assert.equal(st.state.health, "healthy", "probe certified the route");
  assert.equal(routeOf(mock).cancel, false, "healthy proxy + verified WebRTC: traffic is routed");
  assert.equal(routeOf(mock).proxy, `socks://${P.host}:${P.port}`);
});

test("F9: an event that matches an already-verified policy causes no new apply", async () => {
  const { mod, fw } = await boot();
  await mod.handleMessage({ cmd: "setProxy", proxy: P, proxyEnabled: true });
  await flush();
  const before = fw.peerSets.length;
  for (let i = 0; i < 5; i++) { fw.pin(false); fw.level = "controlled_by_this_extension"; }
  await flush();
  assert.equal(fw.peerSets.length, before, "matching events are quiescent once verified");
});

test("F9: real drift to an unsafe value still blocks and is re-asserted", async () => {
  const { mod, mock, fw } = await boot();
  await mod.handleMessage({ cmd: "setProxy", proxy: P, proxyEnabled: true });
  await flush();
  assert.equal(routeOf(mock).cancel, false);
  fw.peerValue = true; // another component re-enables peer connections
  mock.onWebRtcChange!({ value: true, levelOfControl: "controlled_by_this_extension" });
  assert.equal(routeOf(mock).cancel, true, "closed in the same synchronous turn as the event");
  await flush();
  assert.equal(fw.peerValue, false, "re-asserted");
  const st = await mod.handleMessage({ cmd: "getState" });
  assert.equal(st.state.webRtcControlFailed, false);
});

test("F9: a competing controller pinning an unsafe value keeps traffic blocked and does not spin", async () => {
  const { mod, mock, fw } = await boot();
  await mod.handleMessage({ cmd: "setProxy", proxy: P, proxyEnabled: true });
  await flush();
  fw.pin(true);
  await flush();
  assert.equal(routeOf(mock).cancel, true);
  const st = await mod.handleMessage({ cmd: "getState" });
  assert.equal(st.state.webRtcControlFailed, true);
  assert.ok(st.debug.applyCount < 20, `bounded applies (saw ${st.debug.applyCount})`);
});
