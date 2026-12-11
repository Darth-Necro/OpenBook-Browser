// SPDX-License-Identifier: MPL-2.0
// W4 (sidebar): a coherent stale snapshot delivered after a newer one never
// brings back an enabled composer. ONE test per file: the choreography counts
// storage reads, so no other controller may be reading in this process.

import test from "node:test";
import assert from "node:assert/strict";
import { openSidebarPage, flush, terminatedBody, configRecord } from "./harness.js";

const KEY = "assistantSettings";
const REV = "assistantRevision";

test("W4: a read that is stale in BOTH of its gets and lands after a newer 'disabled' read must not re-enable the sidebar", async () => {
  const on = configRecord({ rev: 1, providerId: "ollama", baseUrl: "http://localhost:11434", model: "llama3.1", enabled: true });
  const off = { ...on, rev: 2, enabled: false };
  const { doc, fb } = await openSidebarPage({
    stored: { [KEY]: on, [REV]: 1 },
    granted: ["http://localhost/*"],
    fetch: (async (url: string) => ({ ok: true, status: 200, body: terminatedBody(url) })) as unknown as typeof fetch
  });
  assert.equal(doc.el("composer").hidden, false);
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  let n = 0;
  fb.setStorageHook(async (op) => {
    if (op.area !== "local" || op.op !== "get" || !op.keys.includes(KEY)) return;
    n++;
    // read A (call 1 held, then call 4 = its confirming second get) is a coherent OLD snapshot
    if (n === 1) {
      await gate;
      return { [KEY]: structuredClone(on), [REV]: 1 };
    }
    if (n === 4) return { [KEY]: structuredClone(on), [REV]: 1 };
    return undefined;
  });
  await fb.fireChanged(); // read A starts and is held
  fb.data[KEY] = off;
  fb.data[REV] = 2;
  await fb.fireChanged(); // read B (calls 2,3) sees the disabled configuration
  assert.equal(doc.el("composer").hidden, true);
  release();
  await flush(20);
  assert.equal(doc.el("composer").hidden, true, "the stale snapshot did not bring the composer back");
});

