// SPDX-License-Identifier: MPL-2.0
// W4 / A22 (sidebar): the load-generation guard alone. A slow read that started
// FIRST and finishes LAST can carry the SAME revision with an older session-key
// state (a session key is cleared without a revision change), so the revision
// guard cannot order it; only "the reply to the most recent read wins" can.
// One test per file (the choreography counts reads).
import test from "node:test";
import assert from "node:assert/strict";
import { openSidebarPage, flush, terminatedBody, configRecord, credRecord } from "./harness.js";
import { OPENAI, KEY_A } from "./schedules.js";

const KEY = "assistantSettings";
const CRED = "assistantCred.1";

test("A22: a slow older read carrying a session key that was cleared meanwhile does not bring the key back", async () => {
  const cred = credRecord(1, OPENAI, KEY_A);
  const { doc, fb } = await openSidebarPage({
    stored: { [KEY]: configRecord({ rev: 1, credRev: 1, baseUrl: OPENAI, keyStorage: "session" }), assistantRevision: 1 },
    session: { [CRED]: cred },
    fetch: (async (url: string) => ({ ok: true, status: 200, body: terminatedBody(url) })) as unknown as typeof fetch
  });
  assert.equal(doc.el("composer").hidden, false, "precondition: key present, provider active");
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  let held = false;
  let stale = false;
  fb.setStorageHook(async (op) => {
    if (op.area === "local" && op.op === "get" && op.keys.includes(KEY) && !held) {
      held = true;
      await gate; // read A: started first, finishes last
      return undefined;
    }
    if (stale && op.area === "session" && op.op === "get" && op.keys.includes(CRED)) {
      stale = false;
      return { [CRED]: structuredClone(cred) }; // read A observed the key BEFORE it was cleared
    }
    return undefined;
  });
  await fb.fireChanged(); // read A starts and is held
  delete fb.session[CRED]; // the session key is cleared (no revision change)
  await fb.fireChanged(); // read B: newer, sees no key
  assert.equal(doc.el("composer").hidden, true, "precondition: the key is gone, the provider is inactive");
  stale = true;
  release();
  await flush(20);
  assert.equal(doc.el("composer").hidden, true, "the older read did not resurrect the cleared key");
});
