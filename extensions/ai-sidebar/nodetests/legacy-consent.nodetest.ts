// SPDX-License-Identifier: MPL-2.0
// D2: a pre-v3 acknowledgement is never valid consent. Before schema 3 the
// settings page saved ONE global checkbox whatever provider was selected, so a
// stored `acknowledgedEgress: true` says nothing about the destination or
// locality the record now points at. After migration every provider needs a
// fresh acknowledgement, and the page says so (review and confirm) instead of
// silently breaking.
import test from "node:test";
import assert from "node:assert/strict";
import { parseSettings, getActiveProvider } from "../src/registry.js";
import { openSettingsPage, openSidebarPage, flush } from "./harness.js";
import { recordingFetch, ask, SETTINGS, OPENAI, KEY_A } from "./schedules.js";

const LEGACY_SHAPES: Array<[string, Record<string, unknown>]> = [
  ["v2 ollama, cloud-named model", { v: 2, enabled: true, provider: { id: "ollama", model: "gpt-oss:120b-cloud" }, acknowledgedEgress: true, keyStorage: "session" }],
  ["v2 ollama, ordinary model", { v: 2, enabled: true, provider: { id: "ollama", model: "llama3.1", baseUrl: "http://localhost:11434" }, acknowledgedEgress: true }],
  ["unversioned ollama", { enabled: true, provider: { id: "ollama", model: "llama3.1" }, acknowledgedEgress: true }],
  ["v2 byok with inline key", { v: 2, enabled: true, provider: { id: "byok", model: "m", baseUrl: OPENAI, apiKey: KEY_A }, acknowledgedEgress: true }],
  ["v1 byok with an origin-bound acknowledgement", { v: 1, enabled: true, provider: { id: "byok", model: "m", baseUrl: OPENAI, apiKey: KEY_A }, acknowledgedEgress: true, acknowledgedOrigin: "https://api.openai.com/*" }]
];

for (const [name, raw] of LEGACY_SHAPES) {
  test(`D2 parse: ${name} does not activate and asks for a review`, () => {
    const l = parseSettings(raw);
    assert.equal(getActiveProvider(l.settings), null, "a legacy acknowledgement is not consent");
    assert.equal(l.settings.acknowledgedEgress, false);
    assert.equal(l.settings.acknowledgedIdentity, undefined);
    assert.equal(l.settings.acknowledgedLocality, undefined);
    assert.equal(l.settings.acknowledgedOrigin, undefined);
    assert.equal(l.consentReview, true, "the UI is told this is a review-and-confirm state");
    assert.equal(l.settings.enabled, true, "the configuration itself is preserved");
  });
}

test("D2 parse: a legacy record that was never enabled or never acknowledged is not flagged for review", () => {
  assert.equal(parseSettings({ v: 2, enabled: false, provider: { id: "ollama", model: "m" }, acknowledgedEgress: true }).consentReview, undefined);
  assert.equal(parseSettings({ v: 2, enabled: true, provider: { id: "ollama", model: "m" }, acknowledgedEgress: false }).consentReview, undefined);
});

test("D2 end-to-end: a legacy cloud-named Ollama record sends nothing from the sidebar", async () => {
  const rec = recordingFetch();
  const { doc } = await openSidebarPage({
    fetch: rec.fetch,
    stored: { [SETTINGS]: LEGACY_SHAPES[0]![1] },
    granted: ["http://localhost/*"]
  });
  assert.equal(doc.el("composer").hidden, true);
  await ask(doc, "q");
  assert.equal(rec.sent.length, 0);
});

test("D2 UX: the settings page explains the review, the box is unchecked, and a fresh acknowledgement re-activates", async () => {
  const p = await openSettingsPage({ stored: { [SETTINGS]: LEGACY_SHAPES[1]![1] }, granted: ["http://localhost/*"] });
  assert.match(p.doc.el("status").textContent, /older version of OpenBook/);
  assert.match(p.doc.el("status").textContent, /confirm/i);
  assert.equal(p.doc.el("ack-egress").checked, false, "the old checkbox is not pre-ticked");
  assert.match(p.doc.el("active-line").textContent, /OFF/);
  p.doc.el("save").click();
  await flush();
  assert.match(p.doc.el("status").textContent, /acknowledge/i, "Save without the acknowledgement is refused with the usual message");
  p.doc.el("ack-egress").checked = true;
  p.doc.el("ack-egress").dispatch("change");
  p.doc.el("save").click();
  await flush();
  assert.match(p.doc.el("active-line").textContent, /ON/);
  const stored = p.fb.data[SETTINGS] as Record<string, unknown>;
  assert.equal(stored["v"], 3);
  assert.equal(stored["acknowledgedLocality"], "unknown");
});

test("D2 UX (es): the review message exists in Spanish", async () => {
  const p = await openSettingsPage({ locale: "es", stored: { [SETTINGS]: LEGACY_SHAPES[1]![1] }, granted: ["http://localhost/*"] });
  assert.match(p.doc.el("status").textContent, /versión anterior de OpenBook/);
});
