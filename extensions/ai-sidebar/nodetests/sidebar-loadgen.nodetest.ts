// SPDX-License-Identifier: MPL-2.0
// Track C / AI finding 9: the sidebar re-reads settings on every storage change
// and those reads are asynchronous. A read that finishes AFTER a newer one must
// not be applied, or a configuration the user already replaced (here: enabled)
// comes back.
import test from "node:test";
import assert from "node:assert/strict";
import { openSidebarPage, flush, terminatedBody, activeStore } from "./harness.js";

const KEY = "assistantSettings";
const OLLAMA = { id: "ollama" as const, model: "llama3.1", baseUrl: "http://localhost:11434" };
const rec = (enabled: boolean) => activeStore(OLLAMA, { enabled, rev: enabled ? 1 : 2 })[KEY];

test("an older settings read that lands late does not overwrite a newer one", async () => {
  const { doc, fb } = await openSidebarPage({
    stored: { [KEY]: rec(true) },
    fetch: (async (url: string) => ({ ok: true, status: 200, body: terminatedBody(url) })) as unknown as typeof fetch
  });
  assert.equal(doc.el("composer").hidden, false, "enabled to start");

  const b = (globalThis as unknown as { browser: { storage: { local: { get: (k: string | string[]) => Promise<Record<string, unknown>> } } } }).browser;
  const staleSnapshot = { [KEY]: structuredClone(fb.data[KEY]) }; // what the FIRST read will see
  let release!: () => void;
  const gate = new Promise<void>((r) => { release = r; });
  let call = 0;
  b.storage.local.get = async (k: string | string[]) => {
    call++;
    if (call === 1) {
      await gate; // first read is slow and carries the OLD (enabled) record
      return staleSnapshot;
    }
    return Object.fromEntries((Array.isArray(k) ? k : [k]).map((key) => [key, fb.data[key]]));
  };

  fb.data[KEY] = rec(false); // the user disables the assistant
  await fb.fireChanged(); // read #1 starts (slow)
  await fb.fireChanged(); // read #2 starts and finishes first: disabled
  await flush();
  assert.equal(doc.el("composer").hidden, true, "the newer read disabled the assistant");
  release(); // the stale enabled read now lands
  await flush();
  assert.equal(doc.el("composer").hidden, true, "the stale read must not re-enable the assistant");
  assert.equal(doc.el("disabled-notice").hidden, false);
});
