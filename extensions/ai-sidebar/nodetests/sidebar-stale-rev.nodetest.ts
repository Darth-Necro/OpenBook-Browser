// SPDX-License-Identifier: MPL-2.0
// W4 / A21 (sidebar): a read that is the NEWEST one started but returns an OLDER
// revision than the panel already adopted (storage delivered it late) is
// dropped by the revision guard alone; the load-generation guard cannot help
// because nothing newer was started after it. One test per file.
import test from "node:test";
import assert from "node:assert/strict";
import { openSidebarPage, flush, terminatedBody, configRecord } from "./harness.js";

const KEY = "assistantSettings";
const REV = "assistantRevision";

test("A21: the newest read returning an OLDER revision does not re-enable the sidebar", async () => {
  const on = configRecord({ rev: 1, providerId: "ollama", baseUrl: "http://localhost:11434", model: "llama3.1", enabled: true });
  const off = { ...on, rev: 2, enabled: false };
  const { doc, fb } = await openSidebarPage({
    stored: { [KEY]: on, [REV]: 1 },
    granted: ["http://localhost/*"],
    fetch: (async (url: string) => ({ ok: true, status: 200, body: terminatedBody(url) })) as unknown as typeof fetch
  });
  assert.equal(doc.el("composer").hidden, false);
  fb.data[KEY] = off;
  fb.data[REV] = 2;
  await fb.fireChanged();
  assert.equal(doc.el("composer").hidden, true, "precondition: the disabled revision 2 is adopted");
  // Storage now answers with the OLD coherent snapshot (revision 1) to every read.
  fb.setStorageHook((op) => {
    if (op.area === "local" && op.op === "get" && op.keys.includes(KEY)) return { [KEY]: structuredClone(on), [REV]: 1 };
    return undefined;
  });
  await fb.fireChanged();
  await flush(10);
  assert.equal(doc.el("composer").hidden, true, "revision 1 is older than the adopted revision 2 and is ignored");
});
