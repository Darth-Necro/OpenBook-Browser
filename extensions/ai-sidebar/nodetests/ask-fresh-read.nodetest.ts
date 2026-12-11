// SPDX-License-Identifier: MPL-2.0
// W1: Ask acts on a fresh read of the current configuration, never on the
// panel's cached copy.

import test from "node:test";
import assert from "node:assert/strict";
import { installFakeBrowser, openSettingsPage, newSidebarContext, flush, configRecord, credRecord } from "./harness.js";
import { OPENAI, KEY_A, KEY_B, saveByok, recordingFetch, ask } from "./schedules.js";

const KEY = "assistantSettings";
const REV = "assistantRevision";

test("W1: Ask acts on the CURRENT configuration, not the panel's cache: a Forget whose storage event was lost sends nothing", async () => {
  const rec = recordingFetch();
  const a = await openSettingsPage({});
  await saveByok(a.doc, { baseUrl: OPENAI, key: KEY_A });
  const s = await newSidebarContext({ fetch: rec.fetch });
  assert.equal(s.doc.el("composer").hidden, false, "precondition: the panel adopted an enabled provider");
  a.fb.changedListeners.splice(0); // the panel never hears about what follows
  a.doc.el("forget").click();
  await flush();
  await ask(s.doc, "q");
  assert.equal(rec.sent.length, 0);
  assert.equal(s.doc.el("composer").hidden, true, "and the Ask itself refreshed the panel");
});

test("W1: Ask uses the key that is current NOW, not the one the panel cached", async () => {
  const rec = recordingFetch();
  const fb = installFakeBrowser({
    stored: {
      [KEY]: configRecord({ rev: 1, credRev: 1, baseUrl: OPENAI, keyStorage: "remember" }),
      [REV]: 1,
      "assistantCred.1": credRecord(1, OPENAI, KEY_A)
    }
  });
  const { doc } = await newSidebarContext({ fetch: rec.fetch });
  assert.equal(doc.el("composer").hidden, false);
  fb.changedListeners.splice(0); // rotation happens without an event reaching the panel
  fb.data[KEY] = configRecord({ rev: 2, credRev: 2, baseUrl: OPENAI, keyStorage: "remember" });
  fb.data[REV] = 2;
  fb.data["assistantCred.2"] = credRecord(2, OPENAI, KEY_B);
  delete fb.data["assistantCred.1"];
  await ask(doc, "q");
  assert.equal(rec.sent.length, 1);
  assert.equal(rec.sent[0]!.authorization, `Bearer ${KEY_B}`);
});

