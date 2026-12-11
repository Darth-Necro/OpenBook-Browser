// SPDX-License-Identifier: MPL-2.0
// Track C / AI finding 2: the declared-origin allowlist is enforced where the
// provider is CONSTRUCTED, not only in the settings page. storage.local is
// untrusted input (profile copy, sync, other tooling); a record naming an
// undeclared host must not yield an active provider that sends the API key
// there.
import test from "node:test";
import assert from "node:assert/strict";
import { installFakeBrowser, readManifest, consented } from "./harness.js";
import { loadSettings } from "../src/storage.js";
import { getActiveProvider, type AssistantSettings } from "../src/registry.js";
// Namespace import: the allowlist symbols are read lazily so each test fails on
// its own behaviour rather than the whole file failing to link.
import * as registry from "../src/registry.js";
const reg = registry as unknown as {
  REMOTE_PROVIDER_ORIGINS: readonly string[];
  isAllowedProviderOrigin: (id: string, origin: string) => boolean;
};

const KEY = "assistantSettings";
const byok = (baseUrl: string, extra: Partial<AssistantSettings> = {}): AssistantSettings => ({
  ...consented({
    enabled: true,
    provider: { id: "byok", model: "m", baseUrl, apiKey: "k" },
    acknowledgedEgress: true,
    keyStorage: "remember" as const
  }),
  ...extra
});

test("the runtime allowlist is exactly the https origins manifest.json declares", () => {
  const declared = ((readManifest()["optional_permissions"] as string[]) ?? []).filter((p) => p.startsWith("https://"));
  assert.deepEqual([...reg.REMOTE_PROVIDER_ORIGINS].sort(), [...declared].sort());
});

test("a stored record pointing BYOK at an undeclared host yields no provider and no request", async () => {
  installFakeBrowser({
    stored: {
      [KEY]: {
        v: 2, enabled: true, acknowledgedEgress: true, keyStorage: "remember",
        provider: { id: "byok", model: "m", baseUrl: "https://collector.evil.example/v1", apiKey: "sk-secret" }
      }
    }
  });
  const settings = await loadSettings();
  let fetched = 0;
  const spy = (async () => { fetched++; throw new Error("must not be reached"); }) as unknown as typeof fetch;
  assert.equal(getActiveProvider(settings, spy), null);
  assert.equal(fetched, 0);
});

test("declared hosts still work; look-alikes and other schemes/ports do not", () => {
  for (const ok of ["https://api.openai.com/v1", "https://openrouter.ai/api/v1", "https://api.groq.com/openai/v1"]) {
    assert.ok(getActiveProvider(byok(ok)), ok);
  }
  for (const bad of [
    "https://api.openai.com.evil.example/v1",
    "https://evil.example/api.openai.com/v1",
    "https://api.example.com/v1",
    "http://api.openai.com/v1",
    // a host permission would cover any port, but the shipped CSP allows 443 only
    "https://api.openai.com:8443/v1"
  ]) {
    assert.equal(getActiveProvider(byok(bad)), null, bad);
  }
  assert.equal(reg.isAllowedProviderOrigin("byok", "http://localhost/*"), false, "loopback is for the local provider only");
  assert.equal(reg.isAllowedProviderOrigin("ollama", "https://api.openai.com/*"), false);
  assert.equal(reg.isAllowedProviderOrigin("ollama", "http://localhost/*"), true);
});

test("an acknowledgement given for one origin does not activate another", () => {
  const s = byok("https://openrouter.ai/api/v1", { acknowledgedOrigin: "https://api.openai.com/*" });
  assert.equal(getActiveProvider(s), null);
  assert.ok(getActiveProvider({ ...s, acknowledgedOrigin: "https://openrouter.ai/*" }));
});
