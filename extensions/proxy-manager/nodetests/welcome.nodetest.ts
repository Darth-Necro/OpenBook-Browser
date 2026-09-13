// SPDX-License-Identifier: MPL-2.0
// T2-04: the first-run welcome caller actually invokes chooseNormal.
import test from "node:test";
import assert from "node:assert/strict";
import { wireWelcome, startBrowsingMessage } from "../src/welcome.js";

class FakeButton {
  handler: (() => void) | null = null;
  addEventListener(_t: "click", cb: () => void): void { this.handler = cb; }
  click(): void { this.handler?.(); }
}

function harness() {
  const buttons: Record<string, FakeButton> = {
    "start-browsing": new FakeButton(),
    "configure-proxy": new FakeButton(),
  };
  const sent: Array<{ cmd: string }> = [];
  let openedProxy = 0;
  let doneCount = 0;
  const root = { getButton: (id: string) => buttons[id] ?? null };
  const deps = {
    sendMessage: async (m: { cmd: "chooseNormal" }) => { sent.push(m); return { ok: true }; },
    openProxyConfig: () => { openedProxy++; },
    done: () => { doneCount++; },
  };
  wireWelcome(root, deps);
  return { buttons, sent, get openedProxy() { return openedProxy; }, get doneCount() { return doneCount; } };
}

test("startBrowsingMessage is exactly {cmd:'chooseNormal'}", () => {
  assert.deepEqual(startBrowsingMessage(), { cmd: "chooseNormal" });
});

test("Start Browsing sends chooseNormal to the background and closes onboarding", async () => {
  const h = harness();
  h.buttons["start-browsing"].click();
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(h.sent, [{ cmd: "chooseNormal" }], "must invoke the real chooseNormal command");
  assert.equal(h.doneCount, 1, "onboarding is dismissed after the choice is recorded");
  assert.equal(h.openedProxy, 0);
});

test("Configure Proxy opens proxy configuration (does not choose normal)", () => {
  const h = harness();
  h.buttons["configure-proxy"].click();
  assert.equal(h.openedProxy, 1);
  assert.deepEqual(h.sent, [], "Configure Proxy must not silently choose normal browsing");
});
