// SPDX-License-Identifier: MPL-2.0
// T3-01/T3-02: the welcome page bootstraps itself, invokes the real chooseNormal
// command, and only dismisses onboarding on a CONFIRMED persisted normal choice
// (failure/rejection keep it visible; duplicates are rejected).
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { wireWelcome, bootstrap, startBrowsingMessage, isNormalConfirmed } from "../src/welcome.js";
import { installFakeI18n } from "./i18nfake.js";
installFakeI18n("en");

class FakeButton {
  handler: (() => void) | null = null;
  disabled = false;
  addEventListener(_t: "click", cb: () => void): void { this.handler = cb; }
  click(): void { this.handler?.(); }
}

function fakeDoc(ids: string[]) {
  const els: Record<string, FakeButton | { textContent: string; hidden: boolean }> = {};
  for (const id of ids) els[id] = new FakeButton();
  els["welcome-error"] = { textContent: "", hidden: true };
  return {
    getElementById: (id: string) => (els[id] as unknown) ?? null,
    _els: els,
  };
}

const OK = { ok: true, state: { connectionChoice: "normal", killSwitch: false } };
const tick = () => new Promise((r) => setTimeout(r, 0));

test("startBrowsingMessage is exactly {cmd:'chooseNormal'}", () => {
  assert.deepEqual(startBrowsingMessage(), { cmd: "chooseNormal" });
});

test("isNormalConfirmed requires ok + persisted normal state", () => {
  assert.equal(isNormalConfirmed(OK), true);
  assert.equal(isNormalConfirmed({ ok: true, state: { connectionChoice: "unset", killSwitch: true } }), false);
  assert.equal(isNormalConfirmed({ ok: false, error: "x" }), false);
  assert.equal(isNormalConfirmed(null), false);
});

test("welcome.html loads the module as type=module (not a classic script)", () => {
  const html = readFileSync(fileURLToPath(new URL("../welcome.html", import.meta.url)), "utf8");
  assert.match(html, /<script\s+type="module"\s+src="dist\/welcome\.js"><\/script>/,
    "welcome.html must load dist/welcome.js as an ES module");
  assert.ok(html.includes('id="welcome-error"'), "welcome.html must have an error surface");
});

test("bootstrap wires real buttons; Start Browsing invokes chooseNormal and closes on confirmed ok", async () => {
  const doc = fakeDoc(["start-browsing", "configure-proxy"]);
  const sent: unknown[] = [];
  let closed = 0, opened = 0;
  bootstrap(doc as unknown as Document,
    { sendMessage: async (m) => { sent.push(m); return OK; }, openOptionsPage: () => { opened++; } },
    { close: () => { closed++; } });
  (doc._els["start-browsing"] as FakeButton).click();
  await tick(); await tick();
  assert.deepEqual(sent, [{ cmd: "chooseNormal" }], "must invoke the real chooseNormal command");
  assert.equal(closed, 1, "onboarding closes on confirmed normal");
  (doc._els["configure-proxy"] as FakeButton).click();
  await tick(); await tick(); // OBT4-07: the open is now AWAITED (deferred a microtask)
  assert.equal(opened, 1, "Configure Proxy opens options");
});

test("failed / rejected / unconfirmed responses keep onboarding visible (no dismiss)", async () => {
  for (const resp of [
    { ok: false, error: "boom" },
    { ok: true, state: { connectionChoice: "unset", killSwitch: true } }, // ok but not persisted-normal
  ]) {
    const doc = fakeDoc(["start-browsing", "configure-proxy"]);
    let closed = 0;
    bootstrap(doc as unknown as Document,
      { sendMessage: async () => resp, openOptionsPage: () => {} },
      { close: () => { closed++; } });
    (doc._els["start-browsing"] as FakeButton).click();
    await tick(); await tick();
    assert.equal(closed, 0, `must NOT dismiss for ${JSON.stringify(resp)}`);
    const err = doc._els["welcome-error"] as { textContent: string; hidden: boolean };
    assert.equal(err.hidden, false, "an error must be shown");
    assert.equal((doc._els["start-browsing"] as FakeButton).disabled, false, "retry re-enabled");
  }
  // rejected promise
  const doc = fakeDoc(["start-browsing", "configure-proxy"]);
  let closed = 0;
  bootstrap(doc as unknown as Document,
    { sendMessage: async () => { throw new Error("net"); }, openOptionsPage: () => {} },
    { close: () => { closed++; } });
  (doc._els["start-browsing"] as FakeButton).click();
  await tick(); await tick();
  assert.equal(closed, 0, "rejected message must not dismiss onboarding");
});

test("duplicate Start Browsing clicks send only one command", async () => {
  const doc = fakeDoc(["start-browsing", "configure-proxy"]);
  let calls = 0;
  let resolve!: (v: typeof OK) => void;
  bootstrap(doc as unknown as Document,
    { sendMessage: () => { calls++; return new Promise((r) => (resolve = r)); }, openOptionsPage: () => {} },
    { close: () => {} });
  const btn = doc._els["start-browsing"] as FakeButton;
  btn.click(); btn.click(); btn.click();
  await tick();
  assert.equal(calls, 1, "in-flight submission must block duplicates");
  resolve(OK); await tick();
});
