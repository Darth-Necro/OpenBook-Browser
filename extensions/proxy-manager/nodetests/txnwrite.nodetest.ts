// SPDX-License-Identifier: MPL-2.0
// OBT4-06A + success: welcome completion is transactional with persistence.
// A REJECTED storage write must yield ok:false and keep onboarding visible with
// a retry (never a silent success); a DURABLE write dismisses onboarding. Also
// asserts duplicate submissions persist exactly once. Runs the REAL background
// controller + REAL welcome wiring. This file boots the background module ONCE
// (per-file process isolation) and drives scenarios sequentially.
import test from "node:test";
import assert from "node:assert/strict";
import { wireWelcome, isNormalConfirmed } from "../src/welcome.js";
import { installMock, fakeRoot, tick, type MockCtl } from "./txnhelpers.js";

const mock: MockCtl = installMock();
// eslint-disable-next-line @typescript-eslint/no-explicit-any
let mod: any;

test("boot the controller on a fresh profile", async () => {
  mod = await import("../src/background.js");
  await tick(); await tick(); await tick();
  assert.equal(mod.getState().connectionChoice, "unset", "fresh profile starts unset/fail-closed");
  assert.equal(mod.getState().killSwitch, true);
});

test("OBT4-06A: a REJECTED write => ok:false, onboarding stays visible, no silent success", async () => {
  mock.failNextSet = new Error("QuotaExceededError");
  const { root, start } = fakeRoot();
  let closed = 0; const pending: boolean[] = []; let errorShown: string | null = null;
  wireWelcome(root, {
    sendMessage: (m) => mod.handleMessage(m),
    openProxyConfig: () => {},
    done: () => { closed++; },
    onError: (msg) => { errorShown = msg; },
    setPending: (p) => { pending.push(p); }
  });
  start.click();
  await tick(); await tick(); await tick();

  assert.equal(closed, 0, "must NOT dismiss onboarding when the write failed");
  assert.ok(errorShown, "an error must be surfaced");
  assert.equal(pending[pending.length - 1], false, "retry must be re-enabled");
  const st = mod.getState();
  assert.notEqual(st.connectionChoice, "normal", "an unpersisted choice must not be reported as normal");
  assert.equal(st.killSwitch, true, "runtime stays fail-closed after a failed write");
  assert.notEqual((mock.store["proxyManagerState"] as { connectionChoice?: string })?.connectionChoice, "normal",
    "nothing durable-normal on disk");
});

test("OBT4-06 success: a durable write confirms + persists normal and dismisses onboarding", async () => {
  const { root, start } = fakeRoot();
  let closed = 0; let confirmed = false;
  wireWelcome(root, {
    sendMessage: async (m) => { const r = await mod.handleMessage(m); confirmed = isNormalConfirmed(r); return r; },
    openProxyConfig: () => {},
    done: () => { closed++; },
    onError: () => {},
    setPending: () => {}
  });
  start.click();
  await tick(); await tick(); await tick();

  assert.equal(confirmed, true, "background confirms a persisted normal choice");
  assert.equal(closed, 1, "onboarding dismisses on confirmed durable success");
  assert.equal((mock.store["proxyManagerState"] as { connectionChoice?: string }).connectionChoice, "normal");
  assert.equal((mock.store["proxyManagerState"] as { killSwitch?: boolean }).killSwitch, false);
});

test("OBT4-06: duplicate Start Browsing submissions commit exactly once", async () => {
  const setsBefore = mock.setCount;
  const { root, start } = fakeRoot();
  wireWelcome(root, {
    sendMessage: (m) => mod.handleMessage(m),
    openProxyConfig: () => {},
    done: () => {},
    onError: () => {},
    setPending: () => {}
  });
  start.click(); start.click(); start.click();
  await tick(); await tick(); await tick();
  assert.equal(mock.setCount - setsBefore, 1, "in-flight duplicate submissions persist once");
});
