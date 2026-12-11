// SPDX-License-Identifier: MPL-2.0
// Credential/endpoint binding (ADR-0040 follow-up: configuration identity).
//
// The credential is an IMMUTABLE record under its own revision; the committed
// configuration REFERENCES that revision and the reference is honoured only when
// the credential's identity (provider, scheme, host, port, base path) equals the
// identity of the configuration's endpoint. A reader therefore never pairs an
// old endpoint with a newer key (or the reverse), whatever it observes between
// the owner's writes, and changing the endpoint in the settings page does not
// carry the key or the acknowledgement across to the new destination.
//
// Verification level: the REAL owner.ts / storage.ts / settings.ts against a FAKE
// `browser` (nodetests/harness.ts); no Firefox is involved.
import test from "node:test";
import assert from "node:assert/strict";
import { installFakeBrowser, openSettingsPage, flush, credRecord, configRecord, send } from "./harness.js";
import { loadSettings, loadSettingsResult } from "../src/storage.js";
import { getActiveProvider, identityOf, type AssistantSettings } from "../src/registry.js";

const KEY_A = "fixture-key-A-0001-not-real";
const KEY_B = "fixture-key-B-0002-not-real";
const KEY = "assistantSettings";
const OPENAI = "https://api.openai.com/v1";
const GROQ = "https://api.groq.com/openai/v1";
const OPENROUTER = "https://openrouter.ai/api/v1";

const cand = (baseUrl: string, apiKey: string): AssistantSettings => ({
  enabled: true,
  provider: { id: "byok", model: "m", baseUrl, apiKey },
  acknowledgedEgress: true,
  keyStorage: "session"
});

async function commit(fb: ReturnType<typeof installFakeBrowser>, c: AssistantSettings) {
  const cur = await loadSettingsResult();
  const origin = new URL(c.provider!.baseUrl!).origin.replace(/^(https?:\/\/)/, "$1") + "/*";
  fb.granted.add(origin);
  return send(fb, { cmd: "commit", expectedRev: cur.rev, candidate: c });
}

test("a reader BETWEEN staging the new key and committing never gets key B with endpoint A", async () => {
  const fb = installFakeBrowser();
  assert.equal((await commit(fb, cand(OPENAI, KEY_A))).ok, true);
  const seen: AssistantSettings[] = [];
  fb.setStorageHook(async (op) => {
    // the other context reloads at the instant the configuration write is attempted
    // (the credential for B is already staged, the configuration still names A)
    if (op.area === "local" && op.op === "set" && op.keys.includes(KEY)) {
      fb.setStorageHook(undefined);
      seen.push(await loadSettings());
    }
  });
  assert.equal((await commit(fb, cand(GROQ, KEY_B))).ok, true);
  assert.equal(seen.length, 1);
  const mid = seen[0]!;
  assert.equal(mid.provider?.baseUrl, OPENAI, "the committed configuration still names endpoint A");
  assert.equal(mid.provider?.apiKey, KEY_A, "and carries key A (its own credential), never key B");
  const after = await loadSettings();
  assert.equal(after.provider?.apiKey, KEY_B);
  assert.equal(after.provider?.baseUrl, GROQ);
  assert.ok(getActiveProvider(after));
  // The superseded credential is gone; exactly one is held, for the committed identity.
  const creds = Object.entries(fb.session).filter(([k]) => k.startsWith("assistantCred."));
  assert.equal(creds.length, 1);
  assert.equal((creds[0]![1] as { identity: string }).identity, identityOf("byok", GROQ));
});

test("a held credential whose identity is not the configuration's is refused; pre-identity session keys are not trusted", async () => {
  const fb = installFakeBrowser({
    stored: { [KEY]: configRecord({ rev: 2, credRev: 2, baseUrl: GROQ }) },
    // revision 2 was staged for a DIFFERENT endpoint
    session: { "assistantCred.2": credRecord(2, OPENAI, KEY_A) }
  });
  const r = await loadSettingsResult();
  assert.equal(r.sessionKey, "mismatch");
  assert.equal(r.settings.provider?.apiKey, undefined);
  assert.equal(getActiveProvider(r.settings), null);

  // a credential for the right identity but another REVISION than the record commits to
  fb.session["assistantCred.2"] = credRecord(3, GROQ, KEY_A);
  assert.equal((await loadSettingsResult()).sessionKey, "mismatch");

  // the pre-identity shapes (bare string, {key, origin}) are never used
  delete fb.session["assistantCred.2"];
  fb.session["assistantSessionApiKey"] = KEY_A;
  const r2 = await loadSettingsResult();
  assert.equal(r2.settings.provider?.apiKey, undefined);
  assert.equal(getActiveProvider(r2.settings), null);
  fb.session["assistantSessionApiKey"] = { key: KEY_A, origin: "https://api.groq.com/*" };
  assert.equal(getActiveProvider((await loadSettingsResult()).settings), null, "a host-level binding is ambiguous about the path: re-entry required");

  // the right revision and identity is usable
  fb.session["assistantCred.2"] = credRecord(2, GROQ, KEY_A);
  const r3 = await loadSettingsResult();
  assert.equal(r3.sessionKey, "present");
  assert.ok(getActiveProvider(r3.settings));
});

test("the SAME host under another base path or port is another identity", () => {
  assert.notEqual(identityOf("byok", "https://api.openai.com/v1"), identityOf("byok", "https://api.openai.com/v2"));
  assert.equal(identityOf("byok", "https://api.openai.com/v1"), identityOf("byok", "https://API.OPENAI.COM:443/v1/?q=1#f"), "scheme/host case, default port, trailing slash, query and fragment normalise away");
  assert.notEqual(identityOf("ollama", "http://localhost:11434"), identityOf("ollama", "http://localhost:11435"));
  assert.notEqual(identityOf("ollama", "http://localhost:11434"), identityOf("ollama", "http://127.0.0.1:11434"));
  assert.notEqual(identityOf("ollama", "http://localhost:11434"), identityOf("byok", "https://api.openai.com/v1"));
});

const OPENAI_REC = (): Record<string, unknown> => configRecord({ rev: 1, credRev: 1, baseUrl: OPENAI });
const OPENAI_CRED = () => ({ "assistantCred.1": credRecord(1, OPENAI, KEY_A) });

test("settings page: changing the host clears the key field and the acknowledgement and says why", async () => {
  const p = await openSettingsPage({ stored: { [KEY]: OPENAI_REC() }, session: OPENAI_CRED(), granted: ["https://api.openai.com/*"] });
  assert.equal(p.doc.el("api-key").value, KEY_A);
  assert.equal(p.doc.el("ack-egress").checked, true);
  p.doc.el("base-url").value = OPENROUTER;
  p.doc.el("base-url").dispatch("input");
  await flush();
  assert.equal(p.doc.el("api-key").value, "", "the OpenAI key must not stay in the form for OpenRouter");
  assert.equal(p.doc.el("ack-egress").checked, false, "the acknowledgement was for OpenAI");
  assert.match(p.doc.el("status").textContent, /changed the endpoint/i);
  const writes = p.fb.log.filter((l) => l.startsWith("storage.set") || l.startsWith("storage.session.set")).length;
  p.doc.el("save").click();
  await flush();
  assert.equal(p.fb.log.filter((l) => l.startsWith("storage.set") || l.startsWith("storage.session.set")).length, writes);
  assert.deepEqual(p.fb.requests, [], "no permission was requested for the new host either");
});

test("settings page: changing only the base PATH also clears the key and the acknowledgement", async () => {
  const p = await openSettingsPage({ stored: { [KEY]: OPENAI_REC() }, session: OPENAI_CRED(), granted: ["https://api.openai.com/*"] });
  p.doc.el("base-url").value = "https://api.openai.com/v2";
  p.doc.el("base-url").dispatch("input");
  assert.equal(p.doc.el("api-key").value, "");
  assert.equal(p.doc.el("ack-egress").checked, false);
});

test("settings page: a carried key/acknowledgement is refused even when no field event fired", async () => {
  const p = await openSettingsPage({ stored: { [KEY]: OPENAI_REC() }, session: OPENAI_CRED(), granted: ["https://api.openai.com/*"] });
  p.doc.el("base-url").value = OPENROUTER; // programmatic edit: key and acknowledgement left as they were
  const before = JSON.stringify(p.fb.data[KEY]);
  p.doc.el("save").click();
  await flush();
  assert.equal(JSON.stringify(p.fb.data[KEY]), before, "stored record untouched");
  assert.deepEqual(p.fb.requests, []);
  assert.match(p.doc.el("status").textContent, /changed the endpoint/i);
});

test("settings page: re-entering key and acknowledgement for the new host saves, bound to the new identity", async () => {
  const p = await openSettingsPage({ stored: { [KEY]: OPENAI_REC() }, session: OPENAI_CRED(), granted: ["https://api.openai.com/*"] });
  p.doc.el("base-url").value = OPENROUTER;
  p.doc.el("base-url").dispatch("input");
  p.doc.el("api-key").value = KEY_B;
  p.doc.el("api-key").dispatch("input");
  p.doc.el("ack-egress").checked = true;
  p.doc.el("ack-egress").dispatch("change");
  p.doc.el("save").click();
  await flush();
  const creds = Object.entries(p.fb.session).filter(([k]) => k.startsWith("assistantCred."));
  assert.equal(creds.length, 1, "the old credential is gone, only the new one remains");
  const rec = creds[0]![1] as { key: string; identity: string; rev: number };
  assert.equal(rec.key, KEY_B);
  assert.equal(rec.identity, identityOf("byok", OPENROUTER));
  const stored = p.fb.data[KEY] as { acknowledgedOrigin?: string; acknowledgedIdentity?: string; credRev: number };
  assert.equal(stored.acknowledgedOrigin, "https://openrouter.ai/*");
  assert.equal(stored.acknowledgedIdentity, identityOf("byok", OPENROUTER));
  assert.equal(stored.credRev, rec.rev);
  assert.match(p.doc.el("status").textContent, /enabled/i);
});
