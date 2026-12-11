// SPDX-License-Identifier: MPL-2.0
// D1: a storage READ FAILURE must make the provider unusable. It must never
// fall back to the copy the page adopted earlier (which still holds the key).
import test from "node:test";
import assert from "node:assert/strict";
import { openSettingsPage, newSidebarContext } from "./harness.js";
import { OPENAI, KEY_A, saveByok, recordingFetch, ask } from "./schedules.js";

const FAIL = (): void => {
  throw new Error("storage unavailable");
};

test("D1: Ask after the configuration became unreadable sends nothing and says why", async () => {
  const rec = recordingFetch();
  const a = await openSettingsPage({});
  await saveByok(a.doc, { baseUrl: OPENAI, key: KEY_A });
  const s = await newSidebarContext({ fetch: rec.fetch });
  assert.equal(s.doc.el("composer").hidden, false, "precondition: the sidebar adopted an enabled provider");
  a.fb.setStorageHook((op) => {
    if (op.area === "local" && op.op === "get") FAIL();
  });
  await ask(s.doc, "q");
  assert.equal(rec.sent.length, 0, "no request while the current configuration cannot be read");
  assert.equal(s.doc.el("composer").hidden, true, "the composer is hidden");
  assert.match(s.doc.el("status").textContent, /could not be read/i, "the status names the real problem, not 'turned off'");
});

test("D1: an unreadable configuration on a storage change event turns the sidebar off and aborts nothing silently", async () => {
  const a = await openSettingsPage({});
  await saveByok(a.doc, { baseUrl: OPENAI, key: KEY_A });
  const s = await newSidebarContext({ fetch: recordingFetch().fetch });
  a.fb.setStorageHook((op) => {
    if (op.area === "local" && op.op === "get") FAIL();
  });
  await a.fb.fireChanged();
  assert.equal(s.doc.el("composer").hidden, true);
});

test("D1: the sidebar recovers when storage becomes readable again (the failure is not sticky)", async () => {
  const rec = recordingFetch();
  const a = await openSettingsPage({});
  await saveByok(a.doc, { baseUrl: OPENAI, key: KEY_A });
  const s = await newSidebarContext({ fetch: rec.fetch });
  a.fb.setStorageHook((op) => {
    if (op.area === "local" && op.op === "get") FAIL();
  });
  await a.fb.fireChanged();
  assert.equal(s.doc.el("composer").hidden, true);
  a.fb.setStorageHook(undefined);
  await a.fb.fireChanged();
  assert.equal(s.doc.el("composer").hidden, false, "the committed configuration is shown again once it can be read");
  await ask(s.doc, "q");
  assert.equal(rec.sent.length, 1);
});

test("D1: the settings page does not keep showing an enabled provider after the read fails, and says so", async () => {
  const a = await openSettingsPage({});
  await saveByok(a.doc, { baseUrl: OPENAI, key: KEY_A });
  assert.match(a.doc.el("active-line").textContent, /ON/);
  a.fb.setStorageHook((op) => {
    if (op.area === "local" && op.op === "get") FAIL();
  });
  await a.fb.fireChanged();
  assert.doesNotMatch(a.doc.el("active-line").textContent, /ON/, "no longer claims the assistant is on");
  assert.match(a.doc.el("status").textContent, /could not be read/i);
});
