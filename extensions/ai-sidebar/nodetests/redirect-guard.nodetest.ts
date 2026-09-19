// SPDX-License-Identifier: MPL-2.0
// OB6-REDIRECT regression: a 3xx must NOT be followed.
//
// Both providers are built through the production entry point
// (`getActiveProvider`) and their real `complete()` is driven, so this asserts
// what the shipped code passes to fetch — not what a helper would pass.
//
// Why it matters: the host permission is granted for ONE origin. With the
// default `redirect: "follow"`, a configured endpoint that answers 302 would
// send the prompt (and, for BYOK, the Authorization header) onward to whatever
// origin the redirect names. `redirect: "error"` makes fetch reject instead.
import test from "node:test";
import assert from "node:assert/strict";
import { getActiveProvider, type AssistantSettings } from "../src/registry.js";

function capturingFetch(): { fetch: typeof fetch; inits: RequestInit[]; urls: string[] } {
  const inits: RequestInit[] = [];
  const urls: string[] = [];
  const f = (async (url: string, init: RequestInit) => {
    urls.push(url);
    inits.push(init);
    return {
      ok: true,
      status: 200,
      body: {
        getReader: () => ({
          read: async () => ({ value: undefined, done: true }),
          cancel: async () => undefined,
          releaseLock: () => undefined
        })
      }
    } as unknown as Response;
  }) as unknown as typeof fetch;
  return { fetch: f, inits, urls };
}

async function drive(s: AssistantSettings): Promise<RequestInit> {
  const cap = capturingFetch();
  const p = getActiveProvider(s, cap.fetch);
  assert.ok(p, "the provider must be constructible for this test to mean anything");
  for await (const _ of p!.complete({ messages: [{ role: "user", content: "hi" }] }) as AsyncIterable<string>) {
    /* drain */
  }
  assert.equal(cap.inits.length, 1);
  return cap.inits[0];
}

test("OB6-REDIRECT: the local provider refuses to follow redirects", async () => {
  const init = await drive({
    enabled: true,
    provider: { id: "ollama", model: "llama3.1", baseUrl: "http://localhost:11434" },
    acknowledgedEgress: false
  });
  assert.equal(init.redirect, "error", "ollama fetch must set redirect:'error'");
});

test("OB6-REDIRECT: the BYOK provider refuses to follow redirects (key must not be replayed)", async () => {
  const init = await drive({
    enabled: true,
    provider: { id: "byok", model: "gpt-4o-mini", baseUrl: "https://api.openai.com/v1", apiKey: "sk-x" },
    acknowledgedEgress: true
  });
  assert.equal(init.redirect, "error", "byok fetch must set redirect:'error'");
  assert.match(
    String((init.headers as Record<string, string>)["Authorization"]),
    /^Bearer /,
    "sanity: the key really is on this request, which is why it must not be replayed elsewhere"
  );
});
