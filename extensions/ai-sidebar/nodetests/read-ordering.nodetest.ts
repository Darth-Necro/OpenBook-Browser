// SPDX-License-Identifier: MPL-2.0
// A16: the storage reader publishes ONE coherent snapshot: it re-reads the
// configuration after attaching the credential and retries if it changed.

import test from "node:test";
import assert from "node:assert/strict";
import { installFakeBrowser, configRecord, credRecord } from "./harness.js";
import { loadSettingsResult } from "../src/storage.js";
import { OPENAI, KEY_A, KEY_B } from "./schedules.js";

const KEY = "assistantSettings";
const REV = "assistantRevision";

test("A16: the reader re-reads the configuration and publishes only a snapshot that did not change underneath it", async () => {
  const fb = installFakeBrowser({
    stored: {
      [KEY]: configRecord({ rev: 1, credRev: 1, baseUrl: OPENAI, keyStorage: "remember" }),
      [REV]: 1,
      "assistantCred.1": credRecord(1, OPENAI, KEY_A)
    }
  });
  let changed = false;
  fb.setStorageHook((op) => {
    // while the credential of revision 1 is being read, a Save commits revision 2
    if (!changed && op.area === "local" && op.op === "get" && op.keys.includes("assistantCred.1")) {
      changed = true;
      fb.data[KEY] = configRecord({ rev: 2, credRev: 2, baseUrl: OPENAI, keyStorage: "remember" });
      fb.data[REV] = 2;
      fb.data["assistantCred.2"] = credRecord(2, OPENAI, KEY_B);
    }
  });
  const load = await loadSettingsResult();
  assert.equal(changed, true);
  assert.equal(load.rev, 2, "the snapshot is the NEWER coherent one, not the one read before the change");
  assert.equal(load.settings.provider?.apiKey, KEY_B);
});

test("A16: a configuration that keeps changing under every attempt fails closed instead of publishing a mixed pair", async () => {
  const fb = installFakeBrowser({
    stored: { [KEY]: configRecord({ rev: 1, baseUrl: OPENAI, keyStorage: "session" }), [REV]: 1 }
  });
  let rev = 1;
  fb.setStorageHook((op) => {
    if (op.area === "local" && op.op === "get" && op.keys.includes(KEY) && !op.keys.some((k) => k.startsWith("assistantCred."))) {
      rev++;
      fb.data[KEY] = configRecord({ rev, baseUrl: OPENAI, keyStorage: "session" });
      fb.data[REV] = rev;
    }
  });
  const load = await loadSettingsResult();
  assert.equal(load.problem, "storage-error");
  assert.equal(load.settings.enabled, false);
});
