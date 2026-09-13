// SPDX-License-Identifier: MPL-2.0
// R4-07 tests: confirmation-gate lifecycle. Proves listener counts return to
// baseline after approve/deny/cancel, one click settles at most one action, and
// concurrent confirmations are rejected.
import test from "node:test";
import assert from "node:assert/strict";
import { ConfirmationGate } from "../src/confirmgate.js";

class FakeButton {
  listeners = new Set<() => void>();
  addEventListener(_t: "click", cb: () => void): void { this.listeners.add(cb); }
  removeEventListener(_t: "click", cb: () => void): void { this.listeners.delete(cb); }
  click(): void { for (const cb of [...this.listeners]) cb(); }
  get count(): number { return this.listeners.size; }
}

function make() {
  const approve = new FakeButton();
  const deny = new FakeButton();
  let shown: string | null = null;
  const surface = {
    show(s: string) { shown = s; },
    hide() { shown = null; }
  };
  const gate = new ConfirmationGate(approve, deny, surface);
  return { gate, approve, deny, get shown() { return shown; } };
}

test("approve resolves true and removes BOTH listeners", async () => {
  const h = make();
  const p = h.gate.confirm("copy 5 chars");
  assert.equal(h.approve.count, 1);
  assert.equal(h.deny.count, 1);
  h.approve.click();
  assert.equal(await p, true);
  assert.equal(h.approve.count, 0, "approve listener removed");
  assert.equal(h.deny.count, 0, "deny (opposite) listener ALSO removed");
  assert.equal(h.shown, null, "surface hidden after settle");
});

test("deny resolves false and removes BOTH listeners", async () => {
  const h = make();
  const p = h.gate.confirm("x");
  h.deny.click();
  assert.equal(await p, false);
  assert.equal(h.approve.count, 0);
  assert.equal(h.deny.count, 0);
});

test("one click settles at most one action (idempotent)", async () => {
  const h = make();
  const p = h.gate.confirm("x");
  h.approve.click();
  h.approve.click(); // second click must do nothing
  h.deny.click();    // opposite click after settle must do nothing
  assert.equal(await p, true);
  assert.equal(h.approve.count, 0);
  assert.equal(h.deny.count, 0);
});

test("concurrent confirm while pending resolves false immediately", async () => {
  const h = make();
  const p1 = h.gate.confirm("first");
  const p2 = h.gate.confirm("second"); // rejected: one at a time
  assert.equal(await p2, false);
  assert.equal(h.approve.count, 1, "second confirm must NOT add another listener");
  h.approve.click();
  assert.equal(await p1, true);
  assert.equal(h.approve.count, 0);
});

test("cancel() (disable/teardown) settles false and cleans up", async () => {
  const h = make();
  const p = h.gate.confirm("x");
  h.gate.cancel();
  assert.equal(await p, false);
  assert.equal(h.approve.count, 0);
  assert.equal(h.deny.count, 0);
  assert.equal(h.gate.isPending, false);
});

test("listener count returns to baseline across many cycles (no accumulation)", async () => {
  const h = make();
  for (let i = 0; i < 5; i++) {
    const p = h.gate.confirm(`req ${i}`);
    assert.ok(h.approve.count <= 1 && h.deny.count <= 1, "never more than one listener each");
    (i % 2 === 0 ? h.approve : h.deny).click();
    await p;
    assert.equal(h.approve.count, 0, `approve baseline after cycle ${i}`);
    assert.equal(h.deny.count, 0, `deny baseline after cycle ${i}`);
  }
});
