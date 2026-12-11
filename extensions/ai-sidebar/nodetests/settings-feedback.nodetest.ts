// SPDX-License-Identifier: MPL-2.0
// OB6-SETTINGS regression: the settings page must tell the truth.
//
// Driven through the PRODUCTION entry point: the `DOMContentLoaded` listener
// src/settings.ts registers at import time, the real element ids scraped from
// the shipped settings.html, and the real click/change handlers it binds.
//
// Audit findings encoded here:
//  1. The page never validated the Ollama base URL, so a REMOTE endpoint
//     produced "Assistant enabled." next to "Status: OFF" — and requested a
//     host permission on the way.
//  2. A failed `storage.local.set` was never surfaced: the page claimed the
//     change was applied while nothing was persisted.
//  3. "Assistant enabled." must only ever appear when the saved settings really
//     do produce an active provider.
import test from "node:test";
import assert from "node:assert/strict";
import { openSettingsPage, flush } from "./harness.js";
import { getActiveProvider } from "../src/registry.js";

const KEY = "assistantSettings";

/** Fill the form and press Save. */
async function save(
  doc: Awaited<ReturnType<typeof openSettingsPage>>["doc"],
  form: { provider: string; model?: string; baseUrl?: string; apiKey?: string; enabled?: boolean; ack?: boolean }
): Promise<void> {
  doc.el("provider").value = form.provider;
  doc.el("provider").dispatch("change");
  doc.el("model").value = form.model ?? "llama3.1";
  doc.el("base-url").value = form.baseUrl ?? "";
  doc.el("api-key").value = form.apiKey ?? "";
  doc.el("enabled").checked = form.enabled ?? true;
  // Every Ollama model is acknowledged now (where it runs is not verified).
  doc.el("ack-egress").checked = form.ack ?? form.provider === "ollama";
  // A person ticking the box fires a change event; a pre-ticked carried-over box does not.
  if (doc.el("ack-egress").checked) doc.el("ack-egress").dispatch("change");
  doc.el("save").click();
  await flush();
}

/** The one invariant that ties the two status lines together. */
function assertStatusLinesAgree(doc: Awaited<ReturnType<typeof openSettingsPage>>["doc"]): void {
  const status = doc.el("status").textContent;
  const active = doc.el("active-line").textContent;
  if (/assistant enabled/i.test(status)) {
    assert.match(active, /Status: ON/i, `"${status}" contradicts "${active}"`);
  }
}

const REMOTE_LOCAL_URLS = [
  ["https://collector.example:11434", /local|http:\/\/|localhost/i],
  ["https://localhost:11434", /http:\/\//i],
  ["http://127.0.0.2:11434", /127\.0\.0\.1|localhost/i],
  ["http://[::1]:11434", /127\.0\.0\.1|localhost/i],
  ["http://user:pass@localhost:11434", /credential/i],
  ["definitely not a url", /url|endpoint/i]
] as const;

for (const [url, needle] of REMOTE_LOCAL_URLS) {
  test(`OB6-SETTINGS: local provider with ${JSON.stringify(url)} fails closed BEFORE requesting permissions`, async () => {
    const { doc, fb } = await openSettingsPage();
    await save(doc, { provider: "ollama", baseUrl: url, enabled: true });

    assert.deepEqual(fb.requests, [], "no host permission may be requested for a rejected endpoint");
    assert.doesNotMatch(doc.el("status").textContent, /Assistant enabled/i);
    assert.match(doc.el("status").textContent, needle, `status must explain why: "${doc.el("status").textContent}"`);
    assert.match(doc.el("active-line").textContent, /OFF/i);
    assertStatusLinesAgree(doc);
    const stored = fb.data[KEY] as { enabled?: boolean } | undefined;
    assert.notEqual(stored?.enabled, true, "a rejected endpoint must never persist enabled:true");
  });
}

test("OB6-SETTINGS: a VALID local endpoint enables, says so, and both lines agree", async () => {
  const { doc, fb } = await openSettingsPage();
  await save(doc, { provider: "ollama", baseUrl: "http://localhost:11434", enabled: true });

  assert.deepEqual(fb.requests, [["http://localhost/*"]]);
  assert.match(doc.el("status").textContent, /Assistant enabled/i);
  assert.match(doc.el("active-line").textContent, /Status: ON/i);
  assertStatusLinesAgree(doc);
  assert.ok(getActiveProvider(fb.data[KEY] as never, (() => {}) as unknown as typeof fetch));
});

test("OB6-SETTINGS: an ALLOWLISTED BYOK host enables, grants only that host, and admits the egress", async () => {
  const { doc, fb } = await openSettingsPage();
  await save(doc, {
    provider: "byok",
    model: "gpt-4o-mini",
    baseUrl: "https://api.openai.com/v1",
    apiKey: "sk-x",
    enabled: true,
    ack: true
  });
  assert.deepEqual(fb.requests, [["https://api.openai.com/*"]], "only that one host is requested");
  assert.match(doc.el("status").textContent, /Assistant enabled/i);
  assert.match(doc.el("active-line").textContent, /Status: ON/i);
  assert.match(
    doc.el("active-line").textContent,
    /leaves this device/i,
    "a remote provider must say so on the status line"
  );
  assertStatusLinesAgree(doc);
});

test("OB6-SETTINGS: BYOK without the egress acknowledgement does not enable and does not prompt", async () => {
  const { doc, fb } = await openSettingsPage();
  await save(doc, {
    provider: "byok",
    model: "gpt-4o-mini",
    baseUrl: "https://api.openai.com/v1",
    apiKey: "sk-x",
    enabled: true,
    ack: false
  });
  assert.deepEqual(fb.requests, [], "no permission prompt before the egress is acknowledged");
  assert.doesNotMatch(doc.el("status").textContent, /Assistant enabled/i);
  assert.match(doc.el("status").textContent, /acknowledge/i);
  assertStatusLinesAgree(doc);
});

test("OB6-SETTINGS: a BYOK host outside the allowlist is refused with a clear reason, no request", async () => {
  const { doc, fb } = await openSettingsPage();
  await save(doc, {
    provider: "byok",
    model: "gpt-4o-mini",
    baseUrl: "https://api.not-on-the-list.example/v1",
    apiKey: "sk-x",
    enabled: true,
    ack: true
  });
  assert.deepEqual(fb.requests, [], "an ungrantable host must not trigger a permission prompt");
  assert.doesNotMatch(doc.el("status").textContent, /Assistant enabled/i);
  assert.match(doc.el("status").textContent, /allowlist|allow list|not.*list/i);
  assertStatusLinesAgree(doc);
});

test("OB6-SETTINGS: a FAILED storage.set while enabling is reported, not claimed as saved", async () => {
  const { doc, fb } = await openSettingsPage({ failSet: new Error("QuotaExceededError") });
  await save(doc, { provider: "ollama", baseUrl: "http://localhost:11434", enabled: true });

  assert.doesNotMatch(
    doc.el("status").textContent,
    /Assistant enabled/i,
    "a failed persist must never render as success"
  );
  assert.match(doc.el("status").textContent, /could not save|failed to save|not saved/i);
  assert.match(doc.el("status").textContent, /QuotaExceededError/, "the real reason is shown");
  assert.equal(fb.data[KEY], undefined, "nothing was persisted");
  assert.equal(fb.granted.size, 0, "the just-granted origin is released again — no grant for an unsaved state");
  assert.match(doc.el("active-line").textContent, /OFF/i);
  assertStatusLinesAgree(doc);
});

test("OB6-SETTINGS: a FAILED storage.set while DISABLING is reported, not claimed as disabled", async () => {
  const { doc, fb } = await openSettingsPage({
    stored: {
      [KEY]: {
        v: 2,
        enabled: true,
        provider: { id: "ollama", model: "llama3.1", baseUrl: "http://localhost:11434" },
        acknowledgedEgress: false
      }
    },
    granted: ["http://localhost/*"],
    failSet: new Error("disk I/O error")
  });
  assert.equal(doc.el("enabled").checked, true, "the page opened in the enabled state");

  doc.el("enabled").checked = false;
  doc.el("enabled").dispatch("change");
  await flush();

  assert.doesNotMatch(
    doc.el("status").textContent,
    /^Assistant disabled/i,
    "a failed persist must not be announced as a completed disable"
  );
  assert.match(doc.el("status").textContent, /could not save|failed to save|not saved/i);
  assert.match(doc.el("status").textContent, /disk I\/O error/);
  assert.equal(
    (fb.data[KEY] as { enabled?: boolean }).enabled,
    true,
    "storage still holds the old value — that is exactly why we must not claim success"
  );
  assert.equal(fb.granted.size, 0, "host access is dropped anyway: fail closed");
  assert.equal(
    doc.el("enabled").checked,
    true,
    "the checkbox is put back to the value that is actually persisted"
  );
});

test("OB6-SETTINGS: 'Forget saved settings' deletes the stored record (API key included) and revokes access", async () => {
  const { doc, fb } = await openSettingsPage({
    stored: {
      [KEY]: {
        v: 2,
        enabled: true,
        provider: { id: "byok", model: "gpt-4o-mini", baseUrl: "https://api.openai.com/v1", apiKey: "sk-secret-value" },
        acknowledgedEgress: true
      }
    },
    granted: ["https://api.openai.com/*"]
  });

  doc.el("forget").click();
  await flush();

  assert.equal(fb.data[KEY], undefined, "the persisted record is gone");
  assert.ok(
    !JSON.stringify(fb.data).includes("sk-secret-value"),
    "the stored API key is gone from storage.local"
  );
  assert.equal(fb.granted.size, 0, "host access is revoked with it");
  assert.equal(doc.el("api-key").value, "", "the key is cleared from the form too");
  assert.match(doc.el("active-line").textContent, /OFF/i);
  assert.match(doc.el("status").textContent, /forgot|removed|cleared|deleted/i);
});

test("OB6-SETTINGS: switching away from BYOK does not keep the API key in storage", async () => {
  const { doc, fb } = await openSettingsPage({
    stored: {
      [KEY]: {
        v: 2,
        enabled: true,
        provider: { id: "byok", model: "gpt-4o-mini", baseUrl: "https://api.openai.com/v1", apiKey: "sk-secret-value" },
        acknowledgedEgress: true
      }
    },
    granted: ["https://api.openai.com/*"]
  });
  await save(doc, { provider: "ollama", baseUrl: "http://localhost:11434", enabled: true });

  assert.ok(
    !JSON.stringify(fb.data).includes("sk-secret-value"),
    "the previous provider's API key must not be retained once it is not in use"
  );
});
