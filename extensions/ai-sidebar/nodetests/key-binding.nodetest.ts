// SPDX-License-Identifier: MPL-2.0
// Track C / AI finding 3 + 9: the session API key and the egress acknowledgement
// are bound to the endpoint they were given for. The key and the record are two
// writes and two contexts read them, so a reader between the writes (or after a
// failed second write) must never pair one operator's key with another's
// endpoint; and changing the endpoint in the settings page must not carry the key
// or the acknowledgement across to the new operator.
import test from "node:test";
import assert from "node:assert/strict";
import { installFakeBrowser, openSettingsPage, flush } from "./harness.js";
import { saveSettings, loadSettings, loadSettingsResult } from "../src/storage.js";
import { getActiveProvider, type AssistantSettings } from "../src/registry.js";

const KEY_A = "fixture-key-A-0001-not-real";
const KEY_B = "fixture-key-B-0002-not-real";
const SESSION_KEY = "assistantSessionApiKey";
const KEY = "assistantSettings";

const cfg = (baseUrl: string, apiKey: string): AssistantSettings => ({
  enabled: true,
  provider: { id: "byok", model: "m", baseUrl, apiKey },
  acknowledgedEgress: true,
  keyStorage: "session"
});

test("a reader BETWEEN the key write and the record write never gets key B with endpoint A", async () => {
  const fb = installFakeBrowser();
  assert.equal((await saveSettings(cfg("https://api.openai.com/v1", KEY_A))).ok, true);
  const b = (globalThis as unknown as { browser: { storage: { local: { set: (o: Record<string, unknown>) => Promise<void> } } } }).browser;
  const realSet = b.storage.local.set;
  const seen: AssistantSettings[] = [];
  b.storage.local.set = async (o) => {
    seen.push(await loadSettings()); // the other context reloads mid-save
    return realSet(o);
  };
  assert.equal((await saveSettings(cfg("https://api.groq.com/openai/v1", KEY_B))).ok, true);
  assert.equal(seen.length, 1);
  const mid = seen[0]!;
  assert.equal(mid.provider?.baseUrl, "https://api.openai.com/v1", "the record still names endpoint A");
  assert.notEqual(mid.provider?.apiKey, KEY_B, "key B must not be paired with endpoint A");
  assert.equal(getActiveProvider(mid), null, "so nothing is active in that window");
  // After the save both agree.
  const after = await loadSettings();
  assert.equal(after.provider?.apiKey, KEY_B);
  assert.equal(after.provider?.baseUrl, "https://api.groq.com/openai/v1");
  assert.ok(getActiveProvider(after));
  assert.deepEqual(Object.keys(fb.session[SESSION_KEY] as object).sort(), ["key", "origin"]);
});

test("a held key bound to a different origin is refused on load; a bare-string key is not trusted", async () => {
  const fb = installFakeBrowser({
    stored: { [KEY]: { v: 2, enabled: true, provider: { id: "byok", model: "m", baseUrl: "https://api.groq.com/openai/v1" }, acknowledgedEgress: true, keyStorage: "session" } },
    session: { [SESSION_KEY]: { key: KEY_A, origin: "https://api.openai.com/*" } }
  });
  const r = await loadSettingsResult();
  assert.equal(r.sessionKey, "mismatch");
  assert.equal(r.settings.provider?.apiKey, undefined);
  assert.equal(getActiveProvider(r.settings), null);
  fb.session[SESSION_KEY] = KEY_A; // legacy unbound shape
  const r2 = await loadSettingsResult();
  assert.equal(r2.settings.provider?.apiKey, undefined);
  assert.equal(getActiveProvider(r2.settings), null);
  fb.session[SESSION_KEY] = { key: KEY_A, origin: "https://api.groq.com/*" };
  const r3 = await loadSettingsResult();
  assert.equal(r3.sessionKey, "present");
  assert.ok(getActiveProvider(r3.settings));
});

const OPENAI_REC = {
  v: 2, enabled: true,
  provider: { id: "byok", model: "gpt-4o-mini", baseUrl: "https://api.openai.com/v1" },
  acknowledgedEgress: true, acknowledgedOrigin: "https://api.openai.com/*", keyStorage: "session"
};

test("settings page: changing the host clears the key field and the acknowledgement and says why", async () => {
  const p = await openSettingsPage({
    stored: { [KEY]: structuredClone(OPENAI_REC) },
    session: { [SESSION_KEY]: { key: KEY_A, origin: "https://api.openai.com/*" } },
    granted: ["https://api.openai.com/*"]
  });
  assert.equal(p.doc.el("api-key").value, KEY_A);
  assert.equal(p.doc.el("ack-egress").checked, true);
  p.doc.el("base-url").value = "https://openrouter.ai/api/v1";
  p.doc.el("base-url").dispatch("input");
  await flush();
  assert.equal(p.doc.el("api-key").value, "", "the OpenAI key must not stay in the form for OpenRouter");
  assert.equal(p.doc.el("ack-egress").checked, false, "the acknowledgement was for OpenAI");
  assert.match(p.doc.el("status").textContent, /changed the endpoint/i);
  // Saving now is refused until key and acknowledgement are given again; nothing is written.
  const writes = p.fb.log.filter((l) => l.startsWith("storage.set") || l.startsWith("storage.session.set")).length;
  p.doc.el("save").click();
  await flush();
  assert.equal(p.fb.log.filter((l) => l.startsWith("storage.set") || l.startsWith("storage.session.set")).length, writes);
  assert.deepEqual(p.fb.requests, [], "no permission was requested for the new host either");
});

test("settings page: a carried key/acknowledgement is refused even when no field event fired", async () => {
  const p = await openSettingsPage({
    stored: { [KEY]: structuredClone(OPENAI_REC) },
    session: { [SESSION_KEY]: { key: KEY_A, origin: "https://api.openai.com/*" } },
    granted: ["https://api.openai.com/*"]
  });
  // Programmatic edit: host changed, key and acknowledgement left as they were.
  p.doc.el("base-url").value = "https://openrouter.ai/api/v1";
  const before = { ...(p.fb.data[KEY] as object) };
  p.doc.el("save").click();
  await flush();
  assert.deepEqual(p.fb.data[KEY], before, "stored record untouched");
  assert.deepEqual(p.fb.requests, []);
  assert.match(p.doc.el("status").textContent, /changed the endpoint/i);
});

test("settings page: re-entering key and acknowledgement for the new host saves, bound to the new origin", async () => {
  const p = await openSettingsPage({
    stored: { [KEY]: structuredClone(OPENAI_REC) },
    session: { [SESSION_KEY]: { key: KEY_A, origin: "https://api.openai.com/*" } },
    granted: ["https://api.openai.com/*"]
  });
  p.doc.el("base-url").value = "https://openrouter.ai/api/v1";
  p.doc.el("base-url").dispatch("input");
  p.doc.el("api-key").value = KEY_B;
  p.doc.el("api-key").dispatch("input");
  p.doc.el("ack-egress").checked = true;
  p.doc.el("ack-egress").dispatch("change");
  p.doc.el("save").click();
  await flush();
  assert.deepEqual(p.fb.session[SESSION_KEY], { key: KEY_B, origin: "https://openrouter.ai/*" });
  assert.equal((p.fb.data[KEY] as { acknowledgedOrigin?: string }).acknowledgedOrigin, "https://openrouter.ai/*");
  assert.match(p.doc.el("status").textContent, /enabled/i);
});
