// SPDX-License-Identifier: MPL-2.0
// W4 / A23 (settings page): the revision guard alone refuses an older snapshot
// even when it comes from the newest read. One test per file.
import test from "node:test";
import assert from "node:assert/strict";
import { openSettingsPage, flush, configRecord } from "./harness.js";

const KEY = "assistantSettings";
const REV = "assistantRevision";

test("A23: the newest read returning an OLDER revision does not put the old state back in the settings page", async () => {
  const on = configRecord({ rev: 1, providerId: "ollama", baseUrl: "http://localhost:11434", model: "llama3.1", enabled: true });
  const off = { ...on, rev: 2, enabled: false };
  const p = await openSettingsPage({ stored: { [KEY]: on, [REV]: 1 }, granted: ["http://localhost/*"] });
  assert.match(p.doc.el("active-line").textContent, /ON/);
  p.fb.data[KEY] = off;
  p.fb.data[REV] = 2;
  await p.fb.fireChanged();
  assert.match(p.doc.el("active-line").textContent, /OFF/);
  p.fb.setStorageHook((op) => {
    if (op.area === "local" && op.op === "get" && op.keys.includes(KEY)) return { [KEY]: structuredClone(on), [REV]: 1 };
    return undefined;
  });
  await p.fb.fireChanged();
  await flush(10);
  assert.match(p.doc.el("active-line").textContent, /OFF/, "revision 1 is older than the adopted revision 2");
});
