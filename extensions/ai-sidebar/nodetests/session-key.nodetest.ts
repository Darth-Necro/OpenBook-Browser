// SPDX-License-Identifier: MPL-2.0
// OB-KEY regressions: session-only storage for a remote provider's API key.
//
// Verification level: the REAL settings.ts/storage.ts/registry.ts against a FAKE
// `browser` (nodetests/harness.ts). Browser-restart / extension-reload semantics
// of the real storage.session are checked separately in a real Firefox
// (tests/acceptance/ai-session-key-firefox.py); here a "restart" is simulated by
// reopening the page with storage.local kept and storage.session emptied.
//
// Every credential below is a disposable fixture, not a real key.
import test from "node:test";
import assert from "node:assert/strict";
import { openSettingsPage, flush } from "./harness.js";
import { getActiveProvider, parseSettings, identityOf } from "../src/registry.js";
import { loadSettings } from "../src/storage.js";

const KEY = "assistantSettings";
const SESSION_KEY = "assistantSessionApiKey";
const FIXTURE = "fixture-session-key-0001-not-real";
const OLD = "fixture-remembered-key-0002-not-real";
const OPENAI = "https://api.openai.com/*";
type Page = Awaited<ReturnType<typeof openSettingsPage>>;

const recordRemembered = {
  v: 2,
  enabled: true,
  provider: { id: "byok", model: "gpt-4o-mini", baseUrl: "https://api.openai.com/v1", apiKey: OLD },
  acknowledgedEgress: true
}; // NOTE: no keyStorage field — the pre-feature shape

const status = (p: Page) => p.doc.el("status").textContent;
function allVisibleText(p: Page): string {
  return ["status", "active-line", "key-state"].map((i) => p.doc.el(i).textContent).join(" | ");
}
function assertNoKeyLeak(p: Page, secret: string, where: string): void {
  assert.ok(!allVisibleText(p).includes(secret), `${where}: the key must never appear in UI text`);
}
/** Credential records held in storage.session / storage.local (immutable, revision-numbered). */
function credsIn(store: Record<string, unknown>): Array<{ rev: number; identity: string; key: string }> {
  return Object.entries(store)
    .filter(([k]) => k.startsWith("assistantCred."))
    .map(([, v]) => v as { rev: number; identity: string; key: string });
}
const sessionCreds = (p: Page) => credsIn(p.fb.session);
function localHas(p: Page, secret: string): boolean {
  return JSON.stringify(p.fb.data).includes(secret);
}

async function enterByok(p: Page, o: { key?: string; remember?: boolean } = {}): Promise<void> {
  p.doc.el("provider").value = "byok";
  p.doc.el("provider").dispatch("change");
  p.doc.el("model").value = "gpt-4o-mini";
  p.doc.el("base-url").value = "https://api.openai.com/v1";
  p.doc.el("api-key").value = o.key ?? FIXTURE;
  p.doc.el("key-storage-session").checked = !o.remember;
  p.doc.el("key-storage-remember").checked = !!o.remember;
  p.doc.el("enabled").checked = true;
  p.doc.el("ack-egress").checked = true;
  p.doc.el("save").click();
  await flush();
}

/** Simulate a browser restart: disk (storage.local) and grants survive, memory (storage.session) does not. */
async function restart(p: Page): Promise<Page> {
  return openSettingsPage({ stored: structuredClone(p.fb.data), granted: [...p.fb.granted] });
}

test("OB-KEY-1: session-only key works for its lifetime and is never in storage.local", async () => {
  const p = await openSettingsPage();
  await enterByok(p);
  assert.match(status(p), /^Assistant enabled\./);
  // The key is an immutable credential record in storage.session, bound to the
  // endpoint IDENTITY (provider, scheme, host, port, base path), and referenced
  // by the committed record's credRev.
  assert.equal(sessionCreds(p).length, 1);
  assert.equal(sessionCreds(p)[0]!.key, FIXTURE, "key is held in storage.session");
  assert.equal(sessionCreds(p)[0]!.identity, identityOf("byok", "https://api.openai.com/v1"), "bound to its endpoint identity");
  assert.equal((p.fb.data[KEY] as { credRev: number }).credRev, sessionCreds(p)[0]!.rev, "the record commits to exactly that revision");
  assert.ok(!localHas(p, FIXTURE), "the key is absent from storage.local");
  assert.equal((p.fb.data[KEY] as { keyStorage: string }).keyStorage, "session");
  assert.ok(!("apiKey" in ((p.fb.data[KEY] as { provider: object }).provider)), "record has no apiKey field at all");

  // provider use: the key actually reaches the request
  const settings = await loadSettings();
  const seen: Array<Record<string, string>> = [];
  const f = (async (_u: string, init: RequestInit) => {
    seen.push(init.headers as Record<string, string>);
    return { ok: true, status: 200, json: async () => ({ choices: [{ message: { content: "hi" } }] }), body: null } as unknown as Response;
  }) as unknown as typeof fetch;
  const prov = getActiveProvider(settings, f);
  assert.ok(prov, "the session key activates the provider");
  try {
    const out = prov!.complete({ messages: [{ role: "user", content: "x" }] });
    if (typeof (out as AsyncIterable<string>)[Symbol.asyncIterator] === "function") {
      for await (const _ of out as AsyncIterable<string>) void _;
    } else await out;
  } catch {
    /* response shape is irrelevant; only the request is inspected */
  }
  assert.equal(seen[0]?.["Authorization"], `Bearer ${FIXTURE}`, "key used for the request");
  assertNoKeyLeak(p, FIXTURE, "after save");
});

test("OB-KEY-2: reopening the settings page within the session keeps the key usable and says so", async () => {
  const p = await openSettingsPage();
  await enterByok(p);
  const q = await openSettingsPage({ stored: structuredClone(p.fb.data), session: structuredClone(p.fb.session), granted: [...p.fb.granted] });
  assert.equal(q.doc.el("api-key").value, FIXTURE);
  assert.equal(q.doc.el("key-storage-session").checked, true);
  assert.match(q.doc.el("key-state").textContent, /Saved preference: this session only\. A key is held in memory right now/);
  assert.match(q.doc.el("active-line").textContent, /Status: ON/);
});

test("OB-KEY-3: after a browser restart the session key is GONE, not recovered from disk, and the assistant is off", async () => {
  const p = await openSettingsPage();
  await enterByok(p);
  const q = await restart(p);
  assert.equal(q.doc.el("api-key").value, "", "no key in the form");
  assert.ok(!localHas(q, FIXTURE) && !JSON.stringify(q.fb.session).includes(FIXTURE));
  assert.match(q.doc.el("active-line").textContent, /OFF — enabled in your saved settings, but no session key is held/);
  assert.match(status(q), /none is held/);
  assert.match(q.doc.el("key-state").textContent, /No key is held in memory right now/);
  assert.equal((await loadSettings()).provider?.apiKey, undefined);
  assert.equal(getActiveProvider(await loadSettings()), null, "no provider can be built without the key");
});

test("OB-KEY-4: 'remember' persists across a restart (the explicit alternative)", async () => {
  const p = await openSettingsPage();
  await enterByok(p, { remember: true });
  assert.ok(localHas(p, FIXTURE), "remembered key is in storage.local by choice");
  assert.equal(sessionCreds(p).length, 0, "no session copy when remembering");
  const q = await restart(p);
  assert.equal(q.doc.el("api-key").value, FIXTURE);
  assert.match(q.doc.el("active-line").textContent, /Status: ON/);
  assert.match(q.doc.el("key-state").textContent, /Saved preference: remember/);
});

test("OB-KEY-5: switching a REMEMBERED key to session-only removes the persistent copy", async () => {
  const p = await openSettingsPage({ stored: { [KEY]: recordRemembered }, granted: [OPENAI] });
  assert.equal(p.doc.el("key-storage-remember").checked, true, "migrated user sees their existing choice");
  // A pre-v3 acknowledgement is not carried over (legacy-consent.nodetest.ts):
  // the person reviews and confirms it before the Save can enable the assistant.
  p.doc.el("ack-egress").checked = true;
  p.doc.el("ack-egress").dispatch("change");
  p.doc.el("key-storage-session").checked = true;
  p.doc.el("key-storage-remember").checked = false;
  p.doc.el("save").click();
  await flush();
  assert.ok(!localHas(p, OLD), "the old persistent copy is gone from storage.local");
  assert.equal(sessionCreds(p)[0]?.key, OLD, "the same key is now held for the session only");
  assert.equal((p.fb.data[KEY] as { keyStorage: string }).keyStorage, "session");
  assert.match(status(p), /^Assistant enabled\./);
});

test("OB-KEY-6: switching session-only to remember writes the record then drops the session copy", async () => {
  const p = await openSettingsPage();
  await enterByok(p);
  p.doc.el("key-storage-session").checked = false;
  p.doc.el("key-storage-remember").checked = true;
  p.doc.el("save").click();
  await flush();
  assert.ok(localHas(p, FIXTURE));
  assert.equal(sessionCreds(p).length, 0);
});

test("OB-KEY-7: migration — an existing remembered key is preserved, not moved or dropped", async () => {
  const p = await openSettingsPage({ stored: { [KEY]: recordRemembered }, granted: [OPENAI] });
  assert.equal(JSON.stringify(p.fb.data[KEY]), JSON.stringify(recordRemembered), "page open does not rewrite the record");
  assert.equal(p.doc.el("api-key").value, OLD, "the remembered key is kept, not dropped");
  // The old acknowledgement does not activate the provider (legacy-consent.nodetest.ts):
  // the assistant is off until the person reviews and confirms.
  assert.match(p.doc.el("active-line").textContent, /Status: OFF/);
  assert.match(p.doc.el("status").textContent, /older version of OpenBook/);
  assert.equal(parseSettings(recordRemembered).settings.keyStorage, "remember");
  assert.equal(parseSettings({ ...recordRemembered, provider: { ...recordRemembered.provider, apiKey: undefined } }).settings.keyStorage, "session");
});

test("OB-KEY-8: no storage.session -> session mode is REFUSED; the key never falls back to storage.local", async () => {
  const p = await openSettingsPage({ noSessionStorage: true });
  assert.equal(p.doc.el("key-storage-session").disabled, true, "the option is disabled");
  await enterByok(p);
  assert.ok(!localHas(p, FIXTURE), "nothing written to disk");
  assert.equal(p.fb.data[KEY], undefined);
  assert.match(status(p), /no session storage/);
  assert.doesNotMatch(status(p), /Assistant enabled/);
  assertNoKeyLeak(p, FIXTURE, "refusal");
  assert.equal(p.fb.granted.size, 0, "and the host grant requested for it was released");
});

test("OB-KEY-9: record write fails in session mode -> previous session state restored, nothing on disk", async () => {
  const p = await openSettingsPage();
  p.fb.setFailSet(new Error("QuotaExceededError"));
  await enterByok(p);
  assert.equal(sessionCreds(p).length, 0, "key not left in memory for a configuration that was not saved");
  assert.ok(!localHas(p, FIXTURE));
  assert.match(status(p), /Could not save settings: QuotaExceededError/);
  assertNoKeyLeak(p, FIXTURE, "write failure");
});

test("OB-KEY-10: session set fails -> nothing saved, no key in the message", async () => {
  const p = await openSettingsPage({ failSessionSet: new Error("session quota") });
  await enterByok(p);
  assert.equal(p.fb.data[KEY], undefined);
  assert.match(status(p), /could not hold the key for this session \(session quota\)/);
  assertNoKeyLeak(p, FIXTURE, "session failure");
});

test("OB-KEY-11: disabling the assistant discards a session-only key", async () => {
  const p = await openSettingsPage();
  await enterByok(p);
  p.doc.el("enabled").checked = false;
  p.doc.el("enabled").dispatch("change");
  await flush();
  assert.equal(sessionCreds(p).length, 0);
  assert.ok(!localHas(p, FIXTURE));
  assert.equal(p.doc.el("api-key").value, "");
  assert.match(status(p), /Assistant disabled/);
});

test("OB-KEY-12: Forget clears the session key and the record, reports both", async () => {
  const p = await openSettingsPage();
  await enterByok(p);
  p.doc.el("forget").click();
  await flush();
  assert.equal(sessionCreds(p).length, 0);
  assert.equal(p.fb.data[KEY], undefined);
  assert.equal(p.doc.el("key-storage-session").checked, true, "form back to the safe default");
  assertNoKeyLeak(p, FIXTURE, "forget");
});

test("OB-KEY-13: Forget reports a session-key removal failure instead of claiming it was cleared", async () => {
  const p = await openSettingsPage();
  await enterByok(p);
  const area = (globalThis as unknown as { browser: { storage: { session: { remove: unknown } } } }).browser.storage.session;
  area.remove = async () => {
    throw new Error("session removal failed");
  };
  p.doc.el("forget").click();
  await flush();
  assert.match(status(p), /Could not remove the saved settings: .*session key: session removal failed/);
  assertNoKeyLeak(p, FIXTURE, "forget failure");
});

test("OB-KEY-14: a hand-edited session record that carries a persisted key does not use it", async () => {
  const bad = { ...recordRemembered, keyStorage: "session" };
  const r = parseSettings(bad);
  assert.equal(r.settings.provider?.apiKey, undefined, "the stray persisted key is ignored");
  assert.equal(r.migrated, true, "and flagged so the next save rewrites the record");
  const p = await openSettingsPage({ stored: { [KEY]: bad } });
  assert.equal(p.doc.el("api-key").value, "");
  assert.match(p.doc.el("active-line").textContent, /OFF/);
});

test("OB-KEY-15: a corrupt keyStorage value fails closed", () => {
  const r = parseSettings({ ...recordRemembered, keyStorage: "sync" });
  assert.equal(r.problem, "corrupt-record");
  assert.equal(r.settings.enabled, false);
});

test("OB-KEY-16: non-BYOK providers hold no key anywhere and clear a leftover session key", async () => {
  const p = await openSettingsPage({ session: { [SESSION_KEY]: FIXTURE } });
  p.doc.el("provider").value = "ollama";
  p.doc.el("provider").dispatch("change");
  p.doc.el("model").value = "llama3.1";
  p.doc.el("base-url").value = "http://localhost:11434";
  p.doc.el("enabled").checked = true;
  p.doc.el("ack-egress").checked = true;
  p.doc.el("save").click();
  await flush();
  assert.equal(p.fb.session[SESSION_KEY], undefined, "the leftover pre-identity session key is removed");
  assert.ok(!localHas(p, FIXTURE));
});
