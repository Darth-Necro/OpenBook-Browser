// SPDX-License-Identifier: MPL-2.0
// Accessibility regressions for the sidebar. COMPONENT-LEVEL: the markup
// assertions read the shipped sidebar.html, and the behaviour assertions drive
// the real controller against the fake document (which tracks focus). Nothing
// here is evidence about an installed browser or a real screen reader.
import test from "node:test";
import assert from "node:assert/strict";
import { openSidebarPage, streamingFetch, flush, readPkgFile } from "./harness.js";

const KEY = "assistantSettings";
const OLLAMA = { id: "ollama", model: "llama3.1", baseUrl: "http://localhost:11434" };
const STORED = { [KEY]: { v: 2, enabled: true, provider: OLLAMA, acknowledgedEgress: false } };
const html = readPkgFile("sidebar.html");

/** The opening tag of the element with this id, whitespace-normalised. */
function tag(id: string): string {
  const m = html.match(new RegExp(`<[a-z0-9]+\\b[^>]*\\sid="${id}"[^>]*>`, "i"));
  assert.ok(m, `sidebar.html has no element #${id}`);
  return m[0].replace(/\s+/g, " ");
}

test("a11y: request status is announced through a polite live region", () => {
  // Every request state (streaming, done, interrupted, cancelled, timed out,
  // failed) is written to #status, so this one attribute is what makes them
  // reach assistive technology.
  assert.match(tag("status"), /aria-live="polite"/);
});

test("a11y: the confirmation dialog is named and described", () => {
  const dialog = html.match(/<div\b[^>]*role="alertdialog"[^>]*>/i);
  assert.ok(dialog, "the confirmation dialog must keep role=alertdialog");
  const open = dialog[0].replace(/\s+/g, " ");
  assert.match(open, /aria-modal="true"/);
  const labelledby = open.match(/aria-labelledby="([^"]+)"/);
  const describedby = open.match(/aria-describedby="([^"]+)"/);
  assert.ok(labelledby, "an alertdialog needs an accessible name");
  assert.ok(describedby, "the action summary must be the dialog's description");
  const title = html.match(new RegExp(`id="${labelledby[1]}"[^>]*>([^<]+)<`));
  assert.ok(title && title[1].trim().length > 0, "the element naming the dialog must have text");
  assert.equal(describedby[1], "action-confirm-summary");
});

test("a11y: every form control in the composer has a label", () => {
  for (const id of ["question", "context"]) {
    assert.match(html, new RegExp(`<label for="${id}"[^>]*>[^<]*</label>`), `#${id} needs a <label for>`);
  }
});

/** Finish a request so the copy control is available. */
async function finishedResponse() {
  const sf = streamingFetch();
  const { doc } = await openSidebarPage({ fetch: sf.fetch, stored: STORED });
  doc.el("question").value = "q";
  doc.el("ask").click();
  await flush();
  sf.push(JSON.stringify({ message: { content: "answer" }, done: true }) + "\n");
  await flush();
  assert.equal(doc.el("copy-response").hidden, false);
  return { doc, sf };
}

test("a11y: opening the confirmation moves focus INTO the dialog, onto Cancel", async () => {
  const { doc } = await finishedResponse();
  doc.el("copy-response").focus();
  doc.el("copy-response").click();
  await flush();

  assert.equal(doc.el("action-confirm-overlay").hidden, false);
  assert.equal(doc.activeElement?.id, "action-deny", "focus lands on the safe default inside the dialog");
});

test("a11y: Tab cannot leave the open confirmation dialog", async () => {
  const { doc } = await finishedResponse();
  doc.el("copy-response").focus();
  doc.el("copy-response").click();
  await flush();
  const overlay = doc.el("action-confirm-overlay");

  // Tab from the LAST control wraps to the first...
  assert.equal(doc.activeElement?.id, "action-deny");
  assert.equal(overlay.keydown("Tab"), true, "the browser's default Tab (out of the dialog) is prevented");
  assert.equal(doc.activeElement?.id, "action-approve");
  // ...Shift+Tab from the FIRST wraps to the last...
  assert.equal(overlay.keydown("Tab", true), true);
  assert.equal(doc.activeElement?.id, "action-deny");
  // ...and Tab between the two is left to the browser.
  doc.el("action-approve").focus();
  assert.equal(overlay.keydown("Tab"), false);
});

test("a11y: Escape declines the action and returns focus to the control that opened the dialog", async () => {
  const { doc } = await finishedResponse();
  doc.el("copy-response").focus();
  doc.el("copy-response").click();
  await flush();

  assert.equal(doc.el("action-confirm-overlay").keydown("Escape"), true);
  await flush();

  assert.equal(doc.el("action-confirm-overlay").hidden, true);
  assert.equal(doc.el("status").textContent, "Copy cancelled.", "Escape is the deny path, never approval");
  assert.equal(doc.activeElement?.id, "copy-response", "focus is not dropped when the dialog closes");
  assert.equal(doc.el("action-approve").listenerCount("click"), 0);
  assert.equal(doc.el("action-deny").listenerCount("click"), 0);
});

test("a11y: Escape does nothing when no confirmation is open", async () => {
  const { doc } = await finishedResponse();
  doc.el("copy-response").focus();
  doc.el("copy-response").click();
  await flush();
  doc.el("action-deny").click();
  await flush();
  assert.equal(doc.el("action-confirm-overlay").hidden, true);

  assert.equal(doc.el("action-confirm-overlay").keydown("Escape"), false);
  assert.equal(doc.el("status").textContent, "Copy cancelled.");
});

test("a11y: approving or cancelling with the buttons also returns focus", async () => {
  const { doc } = await finishedResponse();
  for (const button of ["action-deny", "action-approve"]) {
    doc.el("copy-response").focus();
    doc.el("copy-response").click();
    await flush();
    doc.el(button).click();
    await flush();
    assert.equal(doc.activeElement?.id, "copy-response", `focus returns after ${button}`);
  }
});

test("a11y: stopping a request from the keyboard does not drop focus", async () => {
  const sf = streamingFetch();
  const { doc } = await openSidebarPage({ fetch: sf.fetch, stored: STORED });
  doc.el("question").value = "q";
  doc.el("ask").focus();
  doc.el("ask").click();
  await flush();
  sf.push(JSON.stringify({ message: { content: "partial " } }) + "\n");
  await flush();

  doc.el("stop").focus();
  doc.el("stop").click();
  await flush();

  assert.equal(doc.el("stop").hidden, true);
  assert.equal(doc.activeElement?.id, "ask", "focus moves to Ask instead of vanishing with the hidden Stop control");
});

test("a11y: a response that finishes while Stop is focused does not drop focus", async () => {
  const sf = streamingFetch();
  const { doc } = await openSidebarPage({ fetch: sf.fetch, stored: STORED });
  doc.el("question").value = "q";
  doc.el("ask").click();
  await flush();
  doc.el("stop").focus();
  sf.push(JSON.stringify({ message: { content: "answer" }, done: true }) + "\n");
  await flush();

  assert.equal(doc.el("status").textContent, "Done.");
  assert.equal(doc.activeElement?.id, "ask");
});

test("a11y: focus elsewhere is left alone when a request ends", async () => {
  const sf = streamingFetch();
  const { doc } = await openSidebarPage({ fetch: sf.fetch, stored: STORED });
  doc.el("question").value = "q";
  doc.el("ask").click();
  await flush();
  doc.el("context").focus();
  sf.push(JSON.stringify({ message: { content: "answer" }, done: true }) + "\n");
  await flush();

  assert.equal(doc.activeElement?.id, "context", "focus is only moved when it would otherwise be lost");
});
