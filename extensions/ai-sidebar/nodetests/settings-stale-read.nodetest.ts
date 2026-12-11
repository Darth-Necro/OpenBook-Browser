// SPDX-License-Identifier: MPL-2.0
// W4 (settings page): same rule as the sidebar. One test per file (see sidebar-stale-read).

import test from "node:test";
import assert from "node:assert/strict";
import { openSettingsPage, configRecord } from "./harness.js";
import { flush } from "./harness.js";

const KEY = "assistantSettings";
const REV = "assistantRevision";

test("W4 (settings page): a coherent stale snapshot landing after a newer one does not put the old state back", async () => {
  const on = configRecord({ rev: 1, providerId: "ollama", baseUrl: "http://localhost:11434", model: "llama3.1", enabled: true });
  const off = { ...on, rev: 2, enabled: false };
  const p = await openSettingsPage({ stored: { [KEY]: on, [REV]: 1 }, granted: ["http://localhost/*"] });
  assert.match(p.doc.el("active-line").textContent, /ON/);
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  let n = 0;
  p.fb.setStorageHook(async (op) => {
    if (op.area !== "local" || op.op !== "get" || !op.keys.includes(KEY)) return;
    n++;
    if (n === 1) {
      await gate;
      return { [KEY]: structuredClone(on), [REV]: 1 };
    }
    if (n === 4) return { [KEY]: structuredClone(on), [REV]: 1 };
    return undefined;
  });
  await p.fb.fireChanged();
  p.fb.data[KEY] = off;
  p.fb.data[REV] = 2;
  await p.fb.fireChanged();
  assert.match(p.doc.el("active-line").textContent, /OFF/);
  release();
  await flush(20);
  assert.match(p.doc.el("active-line").textContent, /OFF/, "the older snapshot was dropped");
});

