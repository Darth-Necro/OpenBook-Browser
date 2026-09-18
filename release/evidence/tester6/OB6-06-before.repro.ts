// SPDX-License-Identifier: MPL-2.0
// OB6-06 fail-before reproduction (kept verbatim as evidence; NOT part of the
// gate glob). Encodes the DESIRED property against the UNMODIFIED production
// entry point (HomeController at commit 80a3710): two concurrent writers over
// one profile must either BOTH persist, or one must get an explicit failure.
// Two success responses with one missing persisted record are forbidden.
//
// Run:  cp release/evidence/tester6/OB6-06-before.repro.ts extensions/proxy-manager/nodetests/ob606repro.nodetest.ts
//       tools/tsrun/run.sh extensions/proxy-manager/nodetests/ob606repro.nodetest.ts
import test from "node:test";
import assert from "node:assert/strict";
import { HomeController, type HomeStorageAdapter, type HomeElements } from "../src/home.js";
import type { Shortcut } from "../src/shortcuts.js";

class El {
  children: El[] = []; attrs: Record<string, string> = {}; className = ""; hidden = false; value = "";
  private _text = "";
  constructor(public tag: string) {}
  get firstChild(): El | null { return this.children[0] ?? null; }
  appendChild(c: El): void { this.children.push(c); }
  removeChild(c: El): void { this.children = this.children.filter((x) => x !== c); }
  setAttribute(k: string, v: string): void { this.attrs[k] = v; }
  getAttribute(k: string): string | null { return this.attrs[k] ?? null; }
  addEventListener(): void {}
  set textContent(v: string) { this._text = v; }
  get textContent(): string { return this._text; }
}
const fakeDoc = () => ({ createElement: (t: string) => new El(t) } as unknown as Document);
const makeEls = () => ({ grid: new El("section"), titleInput: new El("input"), urlInput: new El("input"),
  addButton: new El("button"), error: new El("p") } as unknown as HomeElements);
// A REAL asynchronous store: every get/set yields to the event loop exactly
// like browser.storage.local (IPC round-trip), so two in-flight commits
// interleave: A reads rev N, B reads rev N, A writes N+1, B writes N+1.
const tick = () => new Promise((r) => setTimeout(r, 0));
function asyncBacking() {
  const data: Record<string, unknown> = {};
  const adapter = (): HomeStorageAdapter => ({
    supported: true,
    async get(k) { await tick(); return data[k]; },
    async set(k, v) { await tick(); data[k] = v; }
  });
  return { data, adapter };
}

test("OB6-06: two concurrent adds over one profile both persist, or one gets an explicit failure", async () => {
  const b = asyncBacking();
  let n = 0;
  const winA = new HomeController(fakeDoc(), makeEls(), b.adapter(), { openUrl: () => {} }, () => `A${++n}`);
  const winB = new HomeController(fakeDoc(), makeEls(), b.adapter(), { openUrl: () => {} }, () => `B${++n}`);
  await winA.init();
  await winB.init();
  // Concurrent (NOT sequential) adds — the shape tester6 reproduced.
  const [okA, okB] = await Promise.all([
    winA.add("From A", "https://a.win/"),
    winB.add("From B", "https://b.win/")
  ]);
  const persisted = ((b.data["openbookHomeShortcuts"] as { shortcuts?: Shortcut[] } | undefined)?.shortcuts ?? [])
    .map((s) => s.url).sort();
  console.log(`okA=${okA} okB=${okB} persisted=${JSON.stringify(persisted)} rev=${(b.data["openbookHomeShortcuts"] as { rev?: number } | undefined)?.rev}`);
  // Forbidden outcome: both callers told "saved" while a record is missing.
  if (okA && okB) {
    assert.deepEqual(persisted, ["https://a.win/", "https://b.win/"],
      "two success responses with a missing persisted record are FORBIDDEN (OB6-06)");
  } else {
    // Otherwise at least the winner must be persisted and the loser told so.
    assert.ok(okA || okB, "at least one add must succeed");
    assert.ok(persisted.includes(okA ? "https://a.win/" : "https://b.win/"), "the acknowledged add is persisted");
  }
});
