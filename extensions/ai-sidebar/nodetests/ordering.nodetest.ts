// SPDX-License-Identifier: MPL-2.0
// Ordering of privacy intent across contexts (N04, N05).
//
// Several settings windows and sidebar panels are independent JavaScript
// contexts. These schedules run the PRODUCTION page controllers (settings.ts,
// sidebar.ts) as separate instances over ONE fake storage / permission
// namespace, with the REAL owner (owner.ts) behind runtime messaging, and assert
// what a request actually carried (destination + Authorization) through a fake
// fetch. A "held" operation is held at the storage or permission boundary, not
// by reaching into controller state.
//
// Verification level: fake `browser`; not a real Firefox.
import test from "node:test";
import assert from "node:assert/strict";
import {
  openSettingsPage,
  newSettingsContext,
  newSidebarContext,
  flush,
  configRecord,
  credRecord,
  streamingFetch
} from "./harness.js";
import {
  OPENAI,
  GROQ,
  KEY_A,
  KEY_B,
  SETTINGS,
  saveByok,
  fillByok,
  recordingFetch,
  ask,
  latch,
  everything
} from "./schedules.js";

const OPENAI_ORIGIN = "https://api.openai.com/*";
const credKeys = (o: Record<string, unknown>) => Object.keys(o).filter((k) => k.startsWith("assistantCred."));

/** A: a settings window that has committed OpenAI/KEY_A (session key). Returns it with a sidebar. */
async function committedA(remember = false) {
  const rec = recordingFetch();
  const a = await openSettingsPage();
  await saveByok(a.doc, { baseUrl: OPENAI, key: KEY_A, remember });
  assert.match(a.doc.el("status").textContent, /^Assistant enabled/);
  const s = await newSidebarContext({ fetch: rec.fetch });
  return { a, s, fb: a.fb, rec };
}

// (4) Forget in B, then toggle Enable off in stale A: the forgotten key stays absent.
test("schedule 4: Forget in B, then Enable-off in stale A, never resurrects the forgotten key or record", async () => {
  const { a, fb } = await committedA(true); // remembered: a stale whole-record write would put the key back on disk
  const b = await newSettingsContext();
  fb.changedListeners.splice(0); // A has NOT processed any storage event: its view is stale
  b.doc.el("forget").click();
  await flush();
  assert.equal(fb.data[SETTINGS], undefined, "B forgot the record");
  assert.ok(!everything(fb).includes(KEY_A), "and the key is nowhere");
  assert.equal(fb.granted.size, 0);

  a.doc.el("enabled").checked = false; // A still believes the old configuration is current
  a.doc.el("enabled").dispatch("change");
  await flush();
  assert.equal(fb.data[SETTINGS], undefined, "disable acted on the CURRENT (empty) configuration: nothing was written back");
  assert.ok(!everything(fb).includes(KEY_A), "the forgotten key stays absent from every storage area");
  assert.equal(credKeys(fb.data).length + credKeys(fb.session).length, 0);
  assert.equal(fb.granted.size, 0);
  assert.equal(a.doc.el("api-key").value, "", "and A's form no longer holds it");
});

// (5) Provider change in B, then stale Retry in A: needed grants survive.
test("schedule 5: provider change in B, then a stale Retry in A, keeps the grant B needs", async () => {
  const rec = await openSettingsPage({
    stored: { [SETTINGS]: configRecord({ rev: 1, providerId: "ollama", baseUrl: "http://localhost:11434", model: "llama3.1", keyStorage: "session" }) },
    granted: ["http://localhost/*", OPENAI_ORIGIN] // openai is an unneeded leftover: A offers Retry
  });
  const { doc: aDoc, fb } = rec;
  assert.equal(aDoc.el("retry-revoke").hidden, false, "A shows the leftover and offers Retry");
  const b = await newSettingsContext();
  fb.changedListeners.splice(0); // A's view never hears about B's change

  await saveByok(b.doc, { baseUrl: OPENAI, key: KEY_B });
  assert.match(b.doc.el("status").textContent, /^Assistant enabled/);
  assert.deepEqual([...fb.granted], [OPENAI_ORIGIN], "B's configuration needs exactly the OpenAI grant");

  aDoc.el("retry-revoke").click(); // stale A computes its keep-set from B's old configuration
  await flush();
  assert.deepEqual([...fb.granted], [OPENAI_ORIGIN], "the grant B's CURRENT configuration needs survives A's stale Retry");
  const removedNeeded = fb.removals.some((r) => r.includes(OPENAI_ORIGIN));
  assert.equal(removedNeeded, false, "the needed grant was never even asked to be removed");
});

// (6) Hold a NEW permission request in A -> Forget in B -> resume A.
test("schedule 6: a Save suspended in permission acquisition does not commit after a later Forget", async () => {
  const gate = latch();
  const a = await openSettingsPage({ requestResult: async () => { await gate.wait; return true; } });
  const { fb } = a;
  const b = await newSettingsContext();
  fillByok(a.doc, { baseUrl: OPENAI, key: KEY_A });
  a.doc.el("save").click();
  await flush();
  assert.equal(fb.requests.length, 1, "A is waiting on its permission prompt");

  b.doc.el("forget").click(); // a later, successful privacy intent
  await flush();

  gate.open(); // the person approves A's (now obsolete) prompt
  await flush();
  assert.equal(fb.requests.length, 1, "no second approval was requested on A's behalf");
  assert.equal(fb.data[SETTINGS], undefined, "A did not commit");
  assert.ok(!everything(fb).includes(KEY_A), "and its key was never stored");
  assert.equal(fb.granted.size, 0, "the grant A's prompt just produced was released: nothing needs it");
  assert.doesNotMatch(a.doc.el("status").textContent, /Assistant enabled/);
  assert.match(a.doc.el("status").textContent, /changed or cleared somewhere else/);
  assert.equal(a.doc.el("api-key").value, "", "the form follows the current (empty) configuration");
});

// (7) Hold an ALREADY-GRANTED permission result -> Forget removes grant/settings -> resume.
test("schedule 7: an already-granted permission result delivered after a Forget commits nothing and asks nothing", async () => {
  const gate = latch();
  const a = await openSettingsPage({
    stored: { [SETTINGS]: configRecord({ rev: 1, credRev: 1, baseUrl: OPENAI, keyStorage: "remember" }), "assistantCred.1": credRecord(1, OPENAI, KEY_A) },
    granted: [OPENAI_ORIGIN],
    requestAddsGrant: false, // the grant already existed; the result just arrives late
    requestResult: async () => { await gate.wait; return true; }
  });
  const { fb } = a;
  const b = await newSettingsContext();
  a.doc.el("model").value = "gpt-4o-mini-2"; // A re-saves
  a.doc.el("save").click();
  await flush();
  assert.equal(fb.requests.length, 1);

  b.doc.el("forget").click();
  await flush();
  assert.equal(fb.granted.size, 0, "Forget removed the grant");
  assert.equal(fb.data[SETTINGS], undefined);

  gate.open(); // "granted: true" arrives although the grant no longer exists
  await flush();
  assert.equal(fb.requests.length, 1, "no new approval was requested");
  assert.equal(fb.data[SETTINGS], undefined, "the late result did not commit");
  assert.ok(!everything(fb).includes(KEY_A));
  assert.equal(fb.granted.size, 0);
  assert.doesNotMatch(a.doc.el("status").textContent, /Assistant enabled/);
});

// (8) Hold an old ENABLED sidebar read -> newer disable -> release the old read -> Ask.
test("schedule 8: an old enabled sidebar read that lands after a newer disable restores neither the UI nor the credential", async () => {
  const { a, s, fb, rec } = await committedA();
  const staleLocal = structuredClone(fb.data);
  const staleSession = structuredClone(fb.session);
  const gate = latch();
  let staleServed = 0;
  fb.setStorageHook(async (op) => {
    // The FIRST sidebar read issued after this point is the old one: it is held and,
    // when released, delivers what storage held when it was issued.
    if (op.op !== "get") return undefined;
    if (op.area === "local" && op.keys.includes(SETTINGS) && !gate.opened() && staleServed === 0) {
      staleServed = 1;
      await gate.wait;
      return Object.fromEntries(op.keys.map((k) => [k, staleLocal[k]]));
    }
    if (staleServed === 1 && gate.opened()) {
      // the remaining reads of that SAME old read (credential, revalidation) are also old
      staleServed = 2;
    }
    if (staleServed === 2 && op.area === "session") return Object.fromEntries(op.keys.map((k) => [k, staleSession[k]]));
    return undefined;
  });
  await fb.fireChanged(); // the sidebar starts read #1 (held, old)
  // B disables through its own window: the NEWER intent
  a.doc.el("enabled").checked = false;
  a.doc.el("enabled").dispatch("change");
  await flush();
  assert.equal(s.doc.el("composer").hidden, true, "the newer read disabled the panel");
  gate.open(); // the old read lands
  await flush();
  fb.setStorageHook(undefined);
  assert.equal(s.doc.el("composer").hidden, true, "the old read did not bring the enabled UI back");
  assert.equal(s.doc.el("disabled-notice").hidden, false);

  await ask(s.doc);
  assert.equal(rec.sent.length, 0, "Ask made no request: the credential was not restored");
  assert.match(s.doc.el("status").textContent, /off/i);
});

test("schedule 8b: an INITIAL sidebar read held across a disable cannot enable the panel", async () => {
  const rec = recordingFetch();
  const a = await openSettingsPage();
  await saveByok(a.doc, { baseUrl: OPENAI, key: KEY_A });
  const { fb } = a;
  const staleLocal = structuredClone(fb.data);
  const staleSession = structuredClone(fb.session);
  const gate = latch();
  let held = false;
  fb.setStorageHook(async (op) => {
    if (op.op !== "get") return undefined;
    if (!held && op.area === "local" && op.keys.includes(SETTINGS)) {
      held = true; // the sidebar's initial read
      await gate.wait;
      return Object.fromEntries(op.keys.map((k) => [k, staleLocal[k]]));
    }
    if (held && gate.opened() && op.area === "session") return Object.fromEntries(op.keys.map((k) => [k, staleSession[k]]));
    if (held && gate.opened() && op.area === "local" && op.keys.includes(SETTINGS)) return Object.fromEntries(op.keys.map((k) => [k, staleLocal[k]]));
    return undefined;
  });
  await import("../src/sidebar.js"); // compile once, so the panel reaches its first read promptly
  const listenersBefore = fb.changedListeners.length;
  const opening = newSidebarContext({ fetch: rec.fetch });
  while (fb.changedListeners.length === listenersBefore) await flush(1);
  await flush();
  // the newer privacy intent lands while the initial read is still outstanding
  const disabling = (async () => {
    a.doc.el("enabled").checked = false;
    a.doc.el("enabled").dispatch("change");
    await flush();
  })();
  await disabling;
  gate.open();
  const s = await opening;
  await flush();
  fb.setStorageHook(undefined);
  assert.equal(s.doc.el("composer").hidden, true, "the stale initial read did not enable the panel");
  await ask(s.doc);
  assert.equal(rec.sent.length, 0);
});

// (9) Late results after newer privacy intent: stream chunks, fetch responses.
test("schedule 9: late stream chunks and a late fetch response after a Forget never become output", async () => {
  const sf = streamingFetch();
  const a = await openSettingsPage();
  await saveByok(a.doc, { baseUrl: OPENAI, key: KEY_A });
  const s = await newSidebarContext({ fetch: sf.fetch });
  const fb = a.fb;
  await ask(s.doc);
  assert.equal(sf.calls.length, 1);
  assert.equal(sf.calls[0]!.init.redirect, "error", "credentials are never replayed to a redirect target");
  sf.push('data: {"choices":[{"delta":{"content":"hello "}}]}\n\n');
  await flush();
  assert.equal(s.doc.el("output").textContent, "hello ");

  const b = await newSettingsContext();
  b.doc.el("forget").click();
  await flush();
  assert.equal((sf.calls[0]!.init.signal as AbortSignal).aborted, true, "the request was aborted");
  sf.push('data: {"choices":[{"delta":{"content":"LATE-SECRET"}}]}\n\ndata: [DONE]\n\n');
  await flush();
  assert.ok(!s.doc.el("output").textContent.includes("LATE-SECRET"), "a late chunk is not current output");
  assert.equal(s.doc.el("status").getAttribute("data-state"), "cancelled");
  assert.equal(s.doc.el("copy-response").hidden, true, "and the response can no longer be copied as if it were current");
  assert.equal(fb.data[SETTINGS], undefined);
});

test("schedule 9b: a fetch whose response arrives after the Forget produces no output", async () => {
  const gate = latch();
  const sent: string[] = [];
  const slow = (async (url: string, init: RequestInit) => {
    sent.push(String((init.headers as Record<string, string>)["Authorization"]));
    await gate.wait;
    const enc = new TextEncoder();
    let n = 0;
    return {
      ok: true,
      status: 200,
      body: { getReader: () => ({ read: async () => (n++ === 0 ? { value: enc.encode('data: {"choices":[{"delta":{"content":"LATE"}}]}\n\ndata: [DONE]\n\n'), done: false } : { value: undefined, done: true }), cancel: async () => undefined, releaseLock: () => undefined }) }
    } as unknown as Response;
  }) as unknown as typeof fetch;
  const a = await openSettingsPage();
  await saveByok(a.doc, { baseUrl: OPENAI, key: KEY_A });
  const s = await newSidebarContext({ fetch: slow });
  await ask(s.doc);
  assert.deepEqual(sent, [`Bearer ${KEY_A}`], "the request was made under the configuration that was current when it started");
  const b = await newSettingsContext();
  b.doc.el("forget").click();
  await flush();
  gate.open();
  await flush();
  assert.equal(s.doc.el("output").textContent, "", "nothing from the late response is shown");
  assert.equal(s.doc.el("status").getAttribute("data-state"), "cancelled");
});

// Confirmation dialogs that could act after the intent are cancelled.
test("a pending copy confirmation is cancelled when the assistant is forgotten", async () => {
  const sf = streamingFetch();
  const a = await openSettingsPage();
  await saveByok(a.doc, { baseUrl: OPENAI, key: KEY_A });
  const s = await newSidebarContext({ fetch: sf.fetch });
  await ask(s.doc);
  sf.push('data: {"choices":[{"delta":{"content":"text"}}]}\n\ndata: [DONE]\n\n');
  await flush();
  assert.equal(s.doc.el("copy-response").hidden, false);
  s.doc.el("copy-response").click();
  await flush();
  assert.equal(s.doc.el("action-confirm-overlay").hidden, false, "the confirmation is showing");
  const b = await newSettingsContext();
  b.doc.el("forget").click();
  await flush();
  assert.equal(s.doc.el("action-confirm-overlay").hidden, true, "Forget cancelled the confirmation that could have acted afterwards");
});

// (10) default-off init and restart: nothing happens.
test("schedule 10: default-off init and restart make no provider request and ask for no permission", async () => {
  const rec = recordingFetch();
  const a = await openSettingsPage();
  const s = await newSidebarContext({ fetch: rec.fetch });
  assert.equal(rec.sent.length, 0);
  assert.deepEqual(a.fb.requests, []);
  assert.deepEqual(a.fb.messages.map((m) => m.cmd), [], "opening the pages sent no command to the owner");
  assert.ok(a.fb.log.every((l) => /^storage(\.session)?\.get:/.test(l) || l === "runtime.openOptionsPage"), `only reads: ${a.fb.log.filter((l) => !/\.get:/.test(l))}`);
  await ask(s.doc);
  assert.equal(rec.sent.length, 0, "Ask with nothing configured sends nothing");

  // restart with a committed-but-session-keyed configuration: the key is gone
  const stored = { [SETTINGS]: configRecord({ rev: 3, credRev: 3, baseUrl: OPENAI }) };
  const a2 = await openSettingsPage({ stored, granted: [OPENAI_ORIGIN] });
  const rec2 = recordingFetch();
  const s2 = await newSidebarContext({ fetch: rec2.fetch });
  await ask(s2.doc);
  assert.equal(rec2.sent.length, 0, "no session key after a restart: no request");
  assert.deepEqual(a2.fb.requests, []);
  assert.equal(s2.doc.el("composer").hidden, true);

  // restart with a disabled record
  const a3 = await openSettingsPage({ stored: { [SETTINGS]: configRecord({ rev: 4, baseUrl: OPENAI, enabled: false, keyStorage: "remember" }) } });
  const rec3 = recordingFetch();
  const s3 = await newSidebarContext({ fetch: rec3.fetch });
  await ask(s3.doc);
  assert.equal(rec3.sent.length, 0);
  assert.deepEqual(a3.fb.requests, []);
});

// Owner liveness: an unloaded-and-restarted background page loses nothing that matters.
test("a restarted owner still refuses a Save that was overtaken (revision, not memory, is the authority)", async () => {
  const gate = latch();
  const a = await openSettingsPage({ requestResult: async () => { await gate.wait; return true; } });
  const { fb } = a;
  const b = await newSettingsContext();
  fillByok(a.doc, { baseUrl: OPENAI, key: KEY_A });
  a.doc.el("save").click();
  await flush();
  b.doc.el("forget").click();
  await flush();
  fb.restartOwner(); // the event page was unloaded: pending tokens are gone
  gate.open();
  await flush();
  assert.equal(fb.data[SETTINGS], undefined);
  assert.equal(fb.granted.size, 0);
});
