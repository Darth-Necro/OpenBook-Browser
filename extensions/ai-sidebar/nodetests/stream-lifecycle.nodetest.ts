// SPDX-License-Identifier: MPL-2.0
// OB6-STREAM regression: what happens to an IN-FLIGHT request when the user
// changes their mind. Driven through the real sidebar controller
// (src/sidebar.ts) and the real shipped sidebar.html element ids.
//
// Audit findings encoded here:
//  1. Disabling the assistant mid-stream aborted the request but told the user
//     NOTHING — the status stayed on "Asking local model…" forever.
//  2. CHANGING the provider (endpoint, model, API key, or provider id) mid-
//     stream did not abort at all: the old provider kept streaming into the
//     sidebar after the user had pointed the assistant somewhere else.
//  3. There was no way to cancel a request at all — the shipped sidebar.html
//     had no stop control, so a hung stream could only be escaped by closing
//     the sidebar.
import test from "node:test";
import assert from "node:assert/strict";
import { openSidebarPage, streamingFetch, flush, activeStore } from "./harness.js";

const KEY = "assistantSettings";

type Prov = { id: "byok" | "ollama"; model: string; baseUrl: string; apiKey?: string };
function store(provider: Prov, enabled = true, rev = 1): Record<string, unknown> {
  return activeStore(provider, { enabled, rev });
}
const OLLAMA: Prov = { id: "ollama", model: "llama3.1", baseUrl: "http://localhost:11434" };

/** Open the sidebar with an active local provider and start a streaming ask. */
async function startAsk() {
  const sf = streamingFetch();
  const { doc, fb } = await openSidebarPage({ fetch: sf.fetch, stored: store(OLLAMA) });
  assert.equal(doc.el("composer").hidden, false, "the composer is visible with an active provider");
  doc.el("question").value = "summarise this";
  doc.el("ask").click();
  await flush();
  sf.push(JSON.stringify({ message: { content: "partial " } }) + "\n");
  await flush();
  assert.equal(doc.el("output").textContent, "partial ", "the stream is live");
  return { doc, fb, sf };
}

test("OB6-STREAM: DISABLING mid-stream aborts the request AND says so", async () => {
  const { doc, fb, sf } = await startAsk();

  fb.data[KEY] = store(OLLAMA, false, 2)[KEY];
  await fb.fireChanged();
  await flush();

  assert.ok(sf.cancelled() > 0, "the response body reader was cancelled");
  assert.match(
    doc.el("status").textContent,
    /cancel|stopped|off/i,
    `the user must be told the request ended: "${doc.el("status").textContent}"`
  );
  assert.doesNotMatch(doc.el("status").textContent, /Asking local model/i, "no stale in-progress message");
  assert.equal(doc.el("composer").hidden, true, "the composer is hidden once the assistant is off");
});

test("OB6-STREAM: CHANGING the provider mid-stream aborts the old request", async () => {
  const { doc, fb, sf } = await startAsk();

  // Same provider id, different endpoint: the old stream must not survive.
  fb.data[KEY] = store({ ...OLLAMA, baseUrl: "http://127.0.0.1:11434" }, true, 2)[KEY];
  await fb.fireChanged();
  await flush();

  assert.ok(sf.cancelled() > 0, "the request against the OLD endpoint was aborted");
  assert.match(doc.el("status").textContent, /cancel|changed|stopped/i);

  // A late chunk from the abandoned stream must not reach the output.
  sf.push(JSON.stringify({ message: { content: "LATE" } }) + "\n");
  await flush();
  assert.ok(
    !doc.el("output").textContent.includes("LATE"),
    "a chunk from the abandoned provider must never be rendered"
  );
});

test("OB6-STREAM: changing the API KEY mid-stream aborts the old request", async () => {
  const sf = streamingFetch();
  const byok: Prov = {
    id: "byok",
    model: "gpt-4o-mini",
    baseUrl: "https://api.openai.com/v1",
    apiKey: "sk-old"
  };
  const { doc, fb } = await openSidebarPage({
    fetch: sf.fetch,
    stored: store(byok)
  });
  doc.el("question").value = "hi";
  doc.el("ask").click();
  await flush();
  sf.push('data: {"choices":[{"delta":{"content":"a"}}]}\n');
  await flush();
  assert.equal(doc.el("output").textContent, "a");

  Object.assign(fb.data, store({ ...byok, apiKey: "sk-new" }, true, 2));
  await fb.fireChanged();
  await flush();
  assert.ok(sf.cancelled() > 0, "rotating the key must abort the request that used the old one");
});

test("OB6-STREAM: the user can STOP an in-flight request from the sidebar", async () => {
  const { doc, sf } = await startAsk();

  assert.equal(doc.el("stop").hidden, false, "the stop control is visible while a request is in flight");
  doc.el("stop").click();
  await flush();

  assert.ok(sf.cancelled() > 0, "stopping cancels the response body reader");
  assert.match(doc.el("status").textContent, /cancel/i);
  assert.equal(doc.el("stop").hidden, true, "the stop control hides once nothing is in flight");

  sf.push(JSON.stringify({ message: { content: "LATE" } }) + "\n");
  await flush();
  assert.ok(!doc.el("output").textContent.includes("LATE"), "no output after a stop");
});

test("OB6-STREAM: the stop control is hidden when nothing is in flight", async () => {
  const sf = streamingFetch();
  const { doc } = await openSidebarPage({ fetch: sf.fetch, stored: store(OLLAMA) });
  assert.equal(doc.el("stop").hidden, true, "no request yet -> no stop control");
});
