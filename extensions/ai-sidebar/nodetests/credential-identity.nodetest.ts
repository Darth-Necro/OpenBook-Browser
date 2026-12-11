// SPDX-License-Identifier: MPL-2.0
// Credential / configuration identity (F02): a usable credential is bound to the
// normalised endpoint identity and to ONE committed configuration revision; the
// pair changes only through the owner's staged-commit protocol.
//
// Schedules 1, 2, 3 and 11. The "other" contexts are independent production
// controllers sharing one fake storage; the assertions are on the request the
// fake fetch actually received (destination + Authorization), not on controller
// internals.
import test from "node:test";
import assert from "node:assert/strict";
import {
  openSettingsPage,
  newSettingsContext,
  newSidebarContext,
  flush,
  configRecord,
  credRecord,
  send
} from "./harness.js";
import {
  OPENAI,
  GROQ,
  OPENROUTER,
  KEY_A,
  KEY_B,
  KEY_C,
  SETTINGS,
  saveByok,
  fillByok,
  recordingFetch,
  ask,
  latch,
  everything
} from "./schedules.js";
import { loadSettingsResult } from "../src/storage.js";
import { getActiveProvider, parseSettings, identityOf } from "../src/registry.js";

const credKeys = (o: Record<string, unknown>) => Object.keys(o).filter((k) => k.startsWith("assistantCred."));
const host = (u: string) => new URL(u).host;

// ------------------------------------------------------------------ schedule 1
test("schedule 1: an Ask during an endpoint/key switch never pairs one endpoint with the other's key", async () => {
  const rec = recordingFetch();
  const a = await openSettingsPage();
  await saveByok(a.doc, { baseUrl: OPENAI, key: KEY_A });
  const s = await newSidebarContext({ fetch: rec.fetch });
  const { fb } = a;

  // Window 1: the switch to GROQ/KEY_B is held at the instant its configuration write is attempted
  // (credential B is already staged; the committed configuration still names OpenAI).
  const gate = latch();
  let held = false;
  fb.setStorageHook(async (op) => {
    if (!held && op.area === "local" && op.op === "set" && op.keys.includes(SETTINGS)) {
      held = true;
      await gate.wait;
    }
    return undefined;
  });
  fillByok(a.doc, { baseUrl: GROQ, key: KEY_B });
  a.doc.el("save").click();
  await flush();
  assert.ok(held, "the switch is mid-commit");
  assert.equal(credKeys(fb.session).length, 2, "key B is staged next to key A");

  await ask(s.doc, "during the switch");
  gate.open();
  await flush();
  fb.setStorageHook(undefined);
  await ask(s.doc, "after the switch");

  assert.equal(rec.sent.length, 2);
  assert.equal(host(rec.sent[0]!.url), "api.openai.com", "during the switch: the OLD destination ...");
  assert.equal(rec.sent[0]!.authorization, `Bearer ${KEY_A}`, "... with its OWN key");
  assert.equal(host(rec.sent[1]!.url), "api.groq.com", "after the switch: the NEW destination ...");
  assert.equal(rec.sent[1]!.authorization, `Bearer ${KEY_B}`, "... with its OWN key");
  assert.equal(credKeys(fb.session).length, 1, "the superseded credential was cleaned up");
});

test("schedule 1b: an Ask between the configuration write and the old-credential cleanup uses the NEW pair", async () => {
  const rec = recordingFetch();
  const a = await openSettingsPage();
  await saveByok(a.doc, { baseUrl: OPENAI, key: KEY_A });
  const s = await newSidebarContext({ fetch: rec.fetch });
  const { fb } = a;
  const gate = latch();
  let held = false;
  fb.setStorageHook(async (op) => {
    // cleanup of the superseded credential (session remove) is held
    if (!held && op.area === "session" && op.op === "remove" && op.keys.some((k) => k.startsWith("assistantCred."))) {
      held = true;
      await gate.wait;
    }
    return undefined;
  });
  fillByok(a.doc, { baseUrl: GROQ, key: KEY_B });
  a.doc.el("save").click();
  await flush();
  assert.ok(held);
  assert.equal((fb.data[SETTINGS] as { credRev: number }).credRev, 2, "the new configuration is already committed");
  await ask(s.doc);
  gate.open();
  await flush();
  assert.equal(host(rec.sent[0]!.url), "api.groq.com");
  assert.equal(rec.sent[0]!.authorization, `Bearer ${KEY_B}`);
});

// ------------------------------------------------------------------ schedule 2
test("schedule 2a: a rejected configuration write with a successful rollback leaves the previous pair intact and usable", async () => {
  const rec = recordingFetch();
  const a = await openSettingsPage();
  await saveByok(a.doc, { baseUrl: OPENAI, key: KEY_A });
  const s = await newSidebarContext({ fetch: rec.fetch });
  const { fb } = a;
  const before = JSON.stringify(fb.data[SETTINGS]);
  let failed = false;
  fb.setStorageHook(async (op) => {
    if (!failed && op.area === "local" && op.op === "set" && op.keys.includes(SETTINGS)) {
      failed = true;
      throw new Error("QuotaExceededError");
    }
    return undefined;
  });
  await saveByok(a.doc, { baseUrl: GROQ, key: KEY_B });
  assert.ok(failed);
  assert.match(a.doc.el("status").textContent, /Could not save settings: QuotaExceededError/);
  assert.doesNotMatch(a.doc.el("status").textContent, /blocked/i, "the rollback succeeded: nothing is blocked");
  assert.equal(JSON.stringify(fb.data[SETTINGS]), before, "the committed record is untouched");
  assert.equal(credKeys(fb.session).length, 1, "the staged key B was removed again");
  assert.ok(!everything(fb).includes(KEY_B));
  await ask(s.doc);
  assert.equal(host(rec.sent[0]!.url), "api.openai.com");
  assert.equal(rec.sent[0]!.authorization, `Bearer ${KEY_A}`, "the previous pair still works");
});

test("schedule 2b: a rejected write whose rollback ALSO fails blocks the provider and says so; no usable half-committed pair", async () => {
  const rec = recordingFetch();
  const a = await openSettingsPage();
  await saveByok(a.doc, { baseUrl: OPENAI, key: KEY_A });
  const s = await newSidebarContext({ fetch: rec.fetch });
  const { fb } = a;
  let writeFailed = false;
  fb.setStorageHook(async (op) => {
    if (op.area === "local" && op.op === "set" && op.keys.includes(SETTINGS) && !writeFailed) {
      writeFailed = true;
      throw new Error("QuotaExceededError");
    }
    // the rollback (removing the staged credential for revision 2) fails too
    if (writeFailed && op.area === "session" && op.op === "remove" && op.keys.includes("assistantCred.2")) {
      throw new Error("remove failed");
    }
    return undefined;
  });
  await saveByok(a.doc, { baseUrl: GROQ, key: KEY_B });
  assert.match(a.doc.el("status").textContent, /could not be removed/i, "the error says the cleanup failed");
  assert.match(a.doc.el("status").textContent, /blocked/i);
  assert.doesNotMatch(a.doc.el("status").textContent, /Assistant enabled/);
  assert.match(a.doc.el("active-line").textContent, /OFF/);
  fb.setStorageHook(undefined);

  await ask(s.doc);
  assert.equal(rec.sent.length, 0, "the unverifiable pair is not used: no request");
  assert.equal(s.doc.el("composer").hidden, true);
  assert.ok(fb.session["assistantCred.2"], "the staged record that could not be removed is still there (unreferenced)");

  // A later successful Save recovers, reuses no revision, and cleans the abandoned record.
  await saveByok(a.doc, { baseUrl: OPENROUTER, key: KEY_C });
  assert.match(a.doc.el("status").textContent, /^Assistant enabled/);
  assert.equal(fb.session["assistantCred.2"], undefined, "the abandoned staged record was cleaned");
  assert.equal(credKeys(fb.session).length, 1);
  assert.ok((fb.data[SETTINGS] as { credRev: number }).credRev > 2, "the new revision is above the abandoned one");
  await ask(s.doc);
  assert.equal(host(rec.sent[0]!.url), "openrouter.ai");
  assert.equal(rec.sent[0]!.authorization, `Bearer ${KEY_C}`);
});

// ------------------------------------------------------------------ schedule 3
test("schedule 3a: two windows saving different configurations from the same base: exactly one wins, no mixed pair", async () => {
  const rec = recordingFetch();
  const a = await openSettingsPage();
  const b = await newSettingsContext();
  const s = await newSidebarContext({ fetch: rec.fetch });
  const { fb } = a;
  fillByok(a.doc, { baseUrl: GROQ, key: KEY_B });
  fillByok(b.doc, { baseUrl: OPENROUTER, key: KEY_C });
  a.doc.el("save").click();
  b.doc.el("save").click();
  await flush();
  const statuses = [a.doc.el("status").textContent, b.doc.el("status").textContent];
  assert.equal(statuses.filter((t) => /^Assistant enabled/.test(t)).length, 1, `exactly one Save succeeded: ${statuses}`);
  assert.equal(statuses.filter((t) => /changed or cleared somewhere else/.test(t)).length, 1, "the other was refused as overtaken");
  const winner = (await loadSettingsResult()).settings.provider!;
  assert.ok(winner.baseUrl === GROQ || winner.baseUrl === OPENROUTER);
  assert.equal(winner.apiKey, winner.baseUrl === GROQ ? KEY_B : KEY_C, "the winner's key goes with the winner's endpoint");
  assert.equal(credKeys(fb.session).length, 1, "the loser left nothing behind");
  assert.equal(fb.granted.size, 1, "and its permission grant was released");
  assert.ok(fb.granted.has(winner.baseUrl === GROQ ? "https://api.groq.com/*" : "https://openrouter.ai/*"));
  await ask(s.doc);
  assert.equal(host(rec.sent[0]!.url), host(winner.baseUrl!));
  assert.equal(rec.sent[0]!.authorization, `Bearer ${winner.apiKey}`);
});

test("schedule 3b: a commit interrupted after staging (the background page is lost) leaves the old pair coherent and is cleaned by the next commit", async () => {
  const rec = recordingFetch();
  const a = await openSettingsPage();
  await saveByok(a.doc, { baseUrl: OPENAI, key: KEY_A });
  const s = await newSidebarContext({ fetch: rec.fetch });
  const { fb } = a;
  fb.setStorageHook(async (op) => {
    if (op.area === "local" && op.op === "set" && op.keys.includes(SETTINGS)) {
      fb.setStorageHook(undefined);
      await new Promise(() => undefined); // the event page dies here: neither commit nor rollback ever runs
    }
    return undefined;
  });
  fillByok(a.doc, { baseUrl: GROQ, key: KEY_B });
  a.doc.el("save").click();
  await flush();
  assert.equal(credKeys(fb.session).length, 2, "an orphaned staged credential exists");
  fb.restartOwner();

  await ask(s.doc);
  assert.equal(host(rec.sent[0]!.url), "api.openai.com", "readers keep using the committed pair");
  assert.equal(rec.sent[0]!.authorization, `Bearer ${KEY_A}`);

  const b = await newSettingsContext();
  await saveByok(b.doc, { baseUrl: OPENROUTER, key: KEY_C });
  assert.match(b.doc.el("status").textContent, /^Assistant enabled/);
  assert.equal(credKeys(fb.session).length, 1, "the orphan was removed, the referenced credential kept");
  const rev = (fb.data[SETTINGS] as { credRev: number }).credRev;
  assert.ok(rev > 2, "the revision of the orphan was not reused");
  assert.equal(fb.session[`assistantCred.${rev}`] !== undefined, true);
  await ask(s.doc);
  assert.equal(rec.sent[1]!.authorization, `Bearer ${KEY_C}`);
});

test("schedule 3c: cleaning an abandoned staged record never deletes the credential a newer successful config references", async () => {
  const fb = (await openSettingsPage()).fb;
  fb.granted.add("https://api.openai.com/*");
  const first = await send(fb, { cmd: "commit", expectedRev: 0, candidate: { enabled: true, provider: { id: "byok", model: "m", baseUrl: OPENAI, apiKey: KEY_A }, acknowledgedEgress: true, keyStorage: "session" } });
  assert.equal(first.ok, true);
  const rev1 = first.load!.rev;
  // an abandoned record from an interrupted commit with a LOWER revision number than the current one
  fb.session["assistantCred.1"] = credRecord(1, GROQ, KEY_B);
  fb.session[`assistantCred.${rev1 + 5}`] = credRecord(rev1 + 5, GROQ, KEY_B);
  const second = await send(fb, { cmd: "commit", expectedRev: rev1, candidate: { enabled: true, provider: { id: "byok", model: "m", baseUrl: OPENAI, apiKey: KEY_C }, acknowledgedEgress: true, keyStorage: "session" } });
  assert.equal(second.ok, true);
  const keep = (fb.data[SETTINGS] as { credRev: number }).credRev;
  assert.ok(keep > rev1 + 5, "the new revision is above every record that exists");
  assert.deepEqual(credKeys(fb.session), [`assistantCred.${keep}`], "only the referenced credential remains");
  assert.equal((await loadSettingsResult()).settings.provider?.apiKey, KEY_C);
});

// ----------------------------------------------------------------- schedule 11
const V2_REMEMBERED = {
  v: 2,
  enabled: true,
  provider: { id: "byok", model: "gpt-4o-mini", baseUrl: OPENAI, apiKey: KEY_A },
  acknowledgedEgress: true
};

test("schedule 11a: a legacy remembered key (key and endpoint in ONE record) is kept, stays unused until the consent is re-confirmed, then migrates on that Save", async () => {
  const rec = recordingFetch();
  const a = await openSettingsPage({ stored: { [SETTINGS]: structuredClone(V2_REMEMBERED) }, granted: ["https://api.openai.com/*"] });
  assert.equal(JSON.stringify(a.fb.data[SETTINGS]), JSON.stringify(V2_REMEMBERED), "opening the page does not rewrite the record");
  const s = await newSidebarContext({ fetch: rec.fetch });
  await ask(s.doc);
  assert.equal(rec.sent.length, 0, "the pre-v3 acknowledgement is not consent for this destination: nothing is sent until it is re-confirmed");
  assert.equal(a.doc.el("api-key").value, KEY_A, "the remembered key is kept in the form");
  a.doc.el("model").value = "gpt-4o"; // a Save in the new format, with the acknowledgement given again
  a.doc.el("ack-egress").checked = true;
  a.doc.el("ack-egress").dispatch("change");
  a.doc.el("save").click();
  await flush();
  const v3 = a.fb.data[SETTINGS] as Record<string, unknown> & { provider: Record<string, unknown> };
  assert.equal(v3["v"], 3);
  assert.equal("apiKey" in v3.provider, false, "the key is no longer inside the configuration record");
  const creds = credKeys(a.fb.data);
  assert.equal(creds.length, 1, "it lives in an immutable credential record, bound to its identity");
  assert.equal((a.fb.data[creds[0]!] as { identity: string }).identity, identityOf("byok", OPENAI));
  await ask(s.doc);
  assert.equal(rec.sent[0]!.authorization, `Bearer ${KEY_A}`, "the same key still reaches the same destination");
});

test("schedule 11b: a legacy session key (origin only, or a bare string) has an ambiguous destination: re-entry is required, nothing is guessed", async () => {
  for (const legacy of [KEY_A, { key: KEY_A, origin: "https://api.openai.com/*" }]) {
    const rec = recordingFetch();
    const a = await openSettingsPage({
      stored: { [SETTINGS]: { v: 2, enabled: true, provider: { id: "byok", model: "m", baseUrl: OPENAI }, acknowledgedEgress: true, keyStorage: "session" } },
      session: { assistantSessionApiKey: legacy },
      granted: ["https://api.openai.com/*"]
    });
    assert.match(a.doc.el("active-line").textContent, /OFF/);
    assert.equal(a.doc.el("api-key").value, "", "the legacy value is not put into the form");
    const s = await newSidebarContext({ fetch: rec.fetch });
    await ask(s.doc);
    assert.equal(rec.sent.length, 0, "and it is never sent anywhere");
    await saveByok(a.doc, { baseUrl: OPENAI, key: KEY_B });
    assert.equal(a.fb.session["assistantSessionApiKey"], undefined, "the unusable legacy value is removed by the next commit");
    await ask(s.doc);
    assert.equal(rec.sent[0]!.authorization, `Bearer ${KEY_B}`);
  }
});

test("schedule 11c: missing session storage, corrupt credential records and a record whose identity disagrees never yield a key", async () => {
  const stored = (extra: Record<string, unknown> = {}) => ({ [SETTINGS]: { ...configRecord({ rev: 2, credRev: 2, baseUrl: OPENAI }), ...extra } });
  // no storage.session at all
  const noSession = await openSettingsPage({ stored: stored(), noSessionStorage: true });
  assert.match(noSession.doc.el("key-state").textContent, /no session storage/i);
  assert.equal(getActiveProvider((await loadSettingsResult()).settings), null);

  // corrupt credential shapes
  for (const bad of [
    "plain-string",
    null,
    [],
    { v: 1, rev: 2, identity: identityOf("byok", OPENAI), key: "" },
    { v: 1, rev: 2, identity: identityOf("byok", OPENAI) },
    { v: 1, rev: "2", identity: identityOf("byok", OPENAI), key: KEY_A },
    { v: 2, rev: 2, identity: identityOf("byok", OPENAI), key: KEY_A },
    { v: 1, rev: 9, identity: identityOf("byok", OPENAI), key: KEY_A },
    { v: 1, rev: 2, identity: identityOf("byok", GROQ), key: KEY_A },
    { v: 1, rev: 2, identity: identityOf("byok", "https://api.openai.com/v2"), key: KEY_A },
    { v: 1, rev: 2, identity: identityOf("ollama", "http://localhost:11434"), key: KEY_A }
  ]) {
    const p = await openSettingsPage({ stored: stored(), session: { "assistantCred.2": bad } });
    const load = await loadSettingsResult();
    assert.equal(load.settings.provider?.apiKey, undefined, `unusable credential ${JSON.stringify(bad)}`);
    assert.equal(getActiveProvider(load.settings), null);
    assert.ok(!p.doc.el("api-key").value);
  }

  // the record's own identity disagrees with its endpoint (hand-edited): the reference is dropped
  const edited = await openSettingsPage({
    stored: stored({ identity: identityOf("byok", GROQ) }),
    session: { "assistantCred.2": credRecord(2, OPENAI, KEY_A) }
  });
  assert.equal((await loadSettingsResult()).settings.provider?.apiKey, undefined);
  assert.ok(edited);

  // a corrupt reference is a corrupt record
  assert.equal(parseSettings({ ...configRecord({ rev: 2, baseUrl: OPENAI }), credRev: "2" }).problem, "corrupt-record");
  assert.equal(parseSettings({ ...configRecord({ rev: 2, baseUrl: OPENAI }), credRev: 0 }).problem, "corrupt-record");
  assert.equal(parseSettings({ ...configRecord({ rev: -1, baseUrl: OPENAI }) }).problem, "corrupt-record");
  // a schema-3 record never carries a key; a stray one is ignored
  const withKey = parseSettings({ ...configRecord({ rev: 2, baseUrl: OPENAI, keyStorage: "remember" }), provider: { id: "byok", model: "m", baseUrl: OPENAI, apiKey: KEY_A } });
  assert.equal(withKey.settings.provider?.apiKey, undefined);
});

test("session credentials stay out of persistent storage and out of every status line; a remembered key is the explicit choice", async () => {
  const a = await openSettingsPage();
  await saveByok(a.doc, { baseUrl: OPENAI, key: KEY_A });
  assert.ok(!JSON.stringify(a.fb.data).includes(KEY_A), "storage.local holds no session key");
  for (const id of ["status", "active-line", "key-state"]) assert.ok(!a.doc.el(id).textContent.includes(KEY_A));
  await saveByok(a.doc, { baseUrl: OPENAI, key: KEY_B, remember: true });
  assert.ok(JSON.stringify(a.fb.data).includes(KEY_B), "a remembered key is in storage.local by the person's explicit choice");
  assert.ok(!JSON.stringify(a.fb.session).includes(KEY_B), "and no longer in session storage");
  assert.ok(!JSON.stringify(a.fb.data).includes(KEY_A), "the superseded key is gone from disk");
  assert.match(a.doc.el("key-state").textContent, /sin cifrar|unencrypted|plain/i);
});
