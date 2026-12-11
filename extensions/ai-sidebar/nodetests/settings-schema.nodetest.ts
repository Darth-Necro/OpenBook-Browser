// SPDX-License-Identifier: MPL-2.0
// OB6-12 regression: persisted settings are UNTRUSTED input.
//
// The production entry point is `loadSettings()` in src/storage.ts (the exact
// function the sidebar and the settings page call) feeding `getActiveProvider()`
// in src/registry.ts. The audit finding: loadSettings spread whatever was in
// storage.local over the typed defaults with no validation, and
// getActiveProvider tested `enabled` / `acknowledgedEgress` for TRUTHINESS — so
// a record holding the strings "false" activated a remote provider object.
//
// Every case below asserts BOTH that no provider object is built AND that the
// injected fetch (which throws if called) is never reached, driving the real
// sidebar page for the end-to-end case.
import test from "node:test";
import assert from "node:assert/strict";
import { installFakeBrowser, throwingFetch, openSidebarPage, flush } from "./harness.js";
import { loadSettings } from "../src/storage.js";
import { getActiveProvider, DEFAULT_SETTINGS, identityOf } from "../src/registry.js";

// The new schema surface is resolved dynamically so the BEHAVIOUR tests below
// fail on behaviour (a provider got built) rather than on a missing import when
// this file is run against the pre-fix sources.
async function schemaApi(): Promise<{
  loadSettingsResult: () => Promise<{
    settings: typeof DEFAULT_SETTINGS;
    problem: string | null;
    migrated: boolean;
  }>;
  SETTINGS_SCHEMA_VERSION: number;
}> {
  const storage = (await import("../src/storage.js")) as Record<string, unknown>;
  const registry = (await import("../src/registry.js")) as Record<string, unknown>;
  assert.equal(
    typeof storage["loadSettingsResult"],
    "function",
    "storage.ts must expose loadSettingsResult() for safe error reporting"
  );
  assert.equal(
    typeof registry["SETTINGS_SCHEMA_VERSION"],
    "number",
    "registry.ts must expose the versioned schema constant"
  );
  return {
    loadSettingsResult: storage["loadSettingsResult"] as never,
    SETTINGS_SCHEMA_VERSION: registry["SETTINGS_SCHEMA_VERSION"] as number
  };
}

/** The schema version this test file was written against. */
const SCHEMA_V = 3;

const KEY = "assistantSettings";
const REMOTE = {
  id: "byok",
  model: "gpt-4o-mini",
  baseUrl: "https://api.openai.com/v1",
  apiKey: "sk-secret-value"
};

/** Load through the real storage module with `raw` sitting in storage.local. */
async function loadStored(raw: unknown) {
  installFakeBrowser({ stored: { [KEY]: raw } });
  return loadSettings();
}

/** Every hostile/corrupt record must land on the off-by-default baseline. */
const HOSTILE: Array<[string, unknown]> = [
  // The exact tester6 repro: stringified booleans are TRUTHY.
  ['enabled:"false" + acknowledgedEgress:"false" + remote provider', {
    enabled: "false", provider: REMOTE, acknowledgedEgress: "false"
  }],
  ['enabled:"true" (string, not boolean)', {
    enabled: "true", provider: REMOTE, acknowledgedEgress: "true"
  }],
  ["enabled:1 / ack:1 (numbers)", { enabled: 1, provider: REMOTE, acknowledgedEgress: 1 }],
  ["enabled:0 / ack:0", { enabled: 0, provider: REMOTE, acknowledgedEgress: 0 }],
  ["enabled:null", { enabled: null, provider: REMOTE, acknowledgedEgress: true }],
  ["enabled:[] (array is truthy)", { enabled: [], provider: REMOTE, acknowledgedEgress: [] }],
  ["enabled:{} (object is truthy)", { enabled: {}, provider: REMOTE, acknowledgedEgress: {} }],
  ['ack:"false" with enabled:true', { enabled: true, provider: REMOTE, acknowledgedEgress: "false" }],
  ["provider is an array", { enabled: true, provider: [REMOTE], acknowledgedEgress: true }],
  ["provider is a string", { enabled: true, provider: "byok", acknowledgedEgress: true }],
  ["provider is a number", { enabled: true, provider: 7, acknowledgedEgress: true }],
  ["provider.id unknown", {
    enabled: true, provider: { ...REMOTE, id: "evilcorp" }, acknowledgedEgress: true
  }],
  ["provider.id is not a string", {
    enabled: true, provider: { ...REMOTE, id: 1 }, acknowledgedEgress: true
  }],
  ["provider.model missing", {
    enabled: true, provider: { id: "byok", baseUrl: "https://api.openai.com/v1", apiKey: "k" },
    acknowledgedEgress: true
  }],
  ["provider.model is a number", {
    enabled: true, provider: { ...REMOTE, model: 3 }, acknowledgedEgress: true
  }],
  ["provider.apiKey is an object", {
    enabled: true, provider: { ...REMOTE, apiKey: { toString: "x" } }, acknowledgedEgress: true
  }],
  ["provider.baseUrl is an array", {
    enabled: true, provider: { ...REMOTE, baseUrl: ["https://api.openai.com/v1"] },
    acknowledgedEgress: true
  }],
  ["top-level record is an array", [{ enabled: true, provider: REMOTE, acknowledgedEgress: true }]],
  ["top-level record is a string", "enabled"],
  ["top-level record is a number", 1],
  ["top-level record is true", true],
  ["unsupported FUTURE schema version", {
    v: SCHEMA_V + 1, enabled: true, provider: REMOTE, acknowledgedEgress: true
  }],
  ["schema version is a string", {
    v: "2", enabled: true, provider: REMOTE, acknowledgedEgress: true
  }]
];

for (const [name, raw] of HOSTILE) {
  test(`OB6-12: ${name} -> OFF, no provider object, no fetch`, async () => {
    const s = await loadStored(raw);
    const { fetch: f, hits } = throwingFetch();
    assert.equal(
      getActiveProvider(s, f),
      null,
      "a corrupt/hostile persisted record must never activate a provider"
    );
    assert.equal(s.enabled, false, "enabled must fall back to the off baseline");
    assert.equal(s.provider, null, "provider must fall back to null");
    assert.equal(s.acknowledgedEgress, false, "egress ack must fall back to false");
    assert.equal(hits(), 0, "no fetch may be attempted");
  });
}

test("OB6-12: unknown persisted keys are dropped, not spread into the settings", async () => {
  const s = await loadStored({
    enabled: true,
    provider: { id: "ollama", model: "llama3.1", baseUrl: "http://localhost:11434", junk: 1 },
    acknowledgedEgress: false,
    extraTopLevel: "attacker-controlled",
    v: SCHEMA_V
  });
  assert.deepEqual(
    Object.keys(s).sort(),
    ["acknowledgedEgress", "enabled", "keyStorage", "provider"],
    "only the declared schema keys survive"
  );
  assert.equal(Object.getPrototypeOf(s), Object.prototype, "plain object, no prototype games");
  assert.deepEqual(
    Object.keys(s.provider ?? {}).sort(),
    ["baseUrl", "id", "model"],
    "only declared provider keys survive"
  );
});

test("OB6-12: a VALID versioned record still activates normally", async () => {
  const s = await loadStored({
    v: SCHEMA_V,
    rev: 1,
    enabled: true,
    provider: { id: "ollama", model: "llama3.1", baseUrl: "http://localhost:11434" },
    acknowledgedEgress: true,
    acknowledgedIdentity: identityOf("ollama", "http://localhost:11434"),
    acknowledgedLocality: "unknown"
  });
  assert.equal(s.enabled, true);
  assert.ok(getActiveProvider(s, (() => {}) as unknown as typeof fetch), "valid record works");
});

test("OB6-12: a schema-2 record's bare acknowledgement is NOT carried over: the assistant stays off until the person confirms again", async () => {
  const s = await loadStored({
    v: 2,
    enabled: true,
    provider: { id: "ollama", model: "llama3.1", baseUrl: "http://localhost:11434" },
    acknowledgedEgress: true
  });
  assert.equal(getActiveProvider(s, (() => {}) as unknown as typeof fetch), null, "no consent screen was ever shown for this destination and locality");
  assert.equal(s.acknowledgedEgress, false);
  assert.equal(s.acknowledgedIdentity, undefined);
  assert.equal(s.acknowledgedLocality, undefined);
});

test("OB6-12: a schema-2 Ollama record WITHOUT consent is inactive until the person acknowledges (locality is unverified)", async () => {
  const s = await loadStored({
    v: 2,
    enabled: true,
    provider: { id: "ollama", model: "llama3.1", baseUrl: "http://localhost:11434" },
    acknowledgedEgress: false
  });
  assert.equal(getActiveProvider(s, (() => {}) as unknown as typeof fetch), null);
});

test("OB6-12: a legacy UNVERSIONED but type-valid record migrates, keeps its configuration and key, and needs the acknowledgement again", async () => {
  installFakeBrowser({
    stored: {
      [KEY]: {
        enabled: true,
        provider: { id: "byok", model: "gpt-4o-mini", baseUrl: "https://api.openai.com/v1", apiKey: "k" },
        acknowledgedEgress: true
      }
    }
  });
  const { loadSettingsResult } = await schemaApi();
  const r = await loadSettingsResult();
  assert.equal(r.problem, null, "a type-valid legacy record is not corrupt");
  assert.equal(r.migrated, true, "it is reported as migrated from the unversioned shape");
  assert.equal(r.settings.enabled, true, "the configuration (and the person's wish to enable) is kept");
  assert.equal(r.consentReview, true, "the page is told to ask for the confirmation");
  assert.equal(getActiveProvider(r.settings, (() => {}) as unknown as typeof fetch), null);
});

test("OB6-12: a corrupt record is reported as a CODE, never by echoing the stored value", async () => {
  installFakeBrowser({ stored: { [KEY]: { enabled: "false", provider: REMOTE, acknowledgedEgress: "false" } } });
  const { loadSettingsResult } = await schemaApi();
  const r = await loadSettingsResult();
  assert.notEqual(r.problem, null, "the corruption is reported");
  assert.ok(
    !JSON.stringify(r).includes("sk-secret-value"),
    "the diagnostic must not echo persisted secrets"
  );
  assert.deepEqual(r.settings, DEFAULT_SETTINGS, "fail closed to the off baseline");
});

test("OB6-12: a storage.get failure fails closed to the off baseline", async () => {
  installFakeBrowser({ stored: {}, failGet: new Error("QuotaExceededError") });
  const { loadSettingsResult } = await schemaApi();
  const r = await loadSettingsResult();
  assert.deepEqual(r.settings, DEFAULT_SETTINGS);
  assert.notEqual(r.problem, null);
});

test("OB6-12: the SIDEBAR page refuses to ask with a corrupt persisted record", async () => {
  const { fetch: f, hits } = throwingFetch();
  const { doc } = await openSidebarPage({
    fetch: f,
    stored: { [KEY]: { enabled: "false", provider: REMOTE, acknowledgedEgress: "false" } }
  });

  assert.equal(doc.el("composer").hidden, true, "composer stays hidden: the assistant is OFF");
  assert.equal(doc.el("disabled-notice").hidden, false, "the disabled notice is shown");

  doc.el("question").value = "what is on this page?";
  doc.el("ask").click();
  await flush();

  assert.equal(hits(), 0, "the sidebar must not reach fetch with a corrupt record");
  assert.match(
    doc.el("status").textContent,
    /off/i,
    "the sidebar says the assistant is off instead of streaming from a remote provider"
  );
});
