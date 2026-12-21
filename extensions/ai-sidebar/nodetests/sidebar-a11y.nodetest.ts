// SPDX-License-Identifier: MPL-2.0
// Accessibility regressions for the sidebar. COMPONENT-LEVEL: the markup
// assertions read the shipped sidebar.html, and the behaviour assertions drive
// the real controller against the fake document (which tracks focus). Nothing
// here is evidence about an installed browser or a real screen reader.
import test from "node:test";
import assert from "node:assert/strict";
import { openSidebarPage, streamingFetch, flush, readPkgFile, activeStore } from "./harness.js";

const KEY = "assistantSettings";
const OLLAMA = { id: "ollama" as const, model: "llama3.1", baseUrl: "http://localhost:11434" };
const STORED = activeStore(OLLAMA);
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

// --- Keyboard run against the built candidate (ADR-0072) ----------------------
// The three behaviours below were OBSERVED in the installed browser driven by
// keyboard only and are pinned here at component level.

const css = readPkgFile("sidebar.css");

/** The declarations of the first rule whose selector list is exactly `selector`. */
function rule(sheet: string, selector: string): string {
  const stripped = sheet.replace(/\/\*[\s\S]*?\*\//g, "");
  const m = stripped.match(new RegExp(`(?:^|})\\s*${selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*\\{([^}]*)\\}`));
  assert.ok(m, `the stylesheet has no \`${selector}\` rule`);
  return m[1].replace(/\s+/g, " ").trim();
}

test("a11y: keyboard focus has its own visible ring, set off from the control", () => {
  // Observed: the default ring on a filled button is accent blue drawn flush
  // against the button's blue. The rule must draw a solid ring in the text
  // colour with a gap, and nothing may switch outlines off.
  const decl = rule(css, ":focus-visible");
  assert.match(decl, /outline:\s*2px solid var\(--fg\)/);
  assert.match(decl, /outline-offset:\s*2px/);
  assert.doesNotMatch(css.replace(/\/\*[\s\S]*?\*\//g, ""), /outline(-style)?:\s*(none|0)\b/, "no rule may remove the focus outline");
  for (const page of ["sidebar.html", "settings.html"]) {
    assert.match(readPkgFile(page), /<link rel="stylesheet" href="sidebar\.css"/, `${page} must load the stylesheet with the ring`);
  }
});

test("a11y: a streamed chunk is APPENDED, so only the new piece is new to the live region", async () => {
  const sf = streamingFetch();
  const { doc } = await openSidebarPage({ fetch: sf.fetch, stored: STORED });
  doc.el("question").value = "q";
  doc.el("ask").click();
  await flush();
  sf.push(JSON.stringify({ message: { content: "one " } }) + "\n");
  await flush();
  sf.push(JSON.stringify({ message: { content: "two" } }) + "\n");
  await flush();
  // `textContent += piece` would have replaced the whole text on every chunk
  // (the output box is aria-live, so everything so far was presented as new).
  assert.deepEqual(doc.el("output").appended, ["one ", "two"]);
  assert.equal(doc.el("output").textContent, "one two");
});

test("a11y: turning the assistant OFF while focus is in the composer moves focus to the off notice", async () => {
  const sf = streamingFetch();
  const { doc, fb } = await openSidebarPage({ fetch: sf.fetch, stored: STORED });
  doc.el("ask").focus();

  fb.data[KEY] = activeStore(OLLAMA, { enabled: false, rev: 2 })[KEY];
  await fb.fireChanged();
  await flush();

  assert.equal(doc.el("composer").hidden, true);
  assert.equal(doc.el("disabled-notice").hidden, false);
  assert.equal(doc.activeElement?.id, "open-settings", "focus must not be left on a control inside a hidden section");
});

test("a11y: turning the assistant ON while focus is on the off notice moves focus to the question", async () => {
  const sf = streamingFetch();
  const { doc, fb } = await openSidebarPage({ fetch: sf.fetch, stored: activeStore(OLLAMA, { enabled: false }) });
  assert.equal(doc.el("disabled-notice").hidden, false);
  doc.el("open-settings").focus();

  fb.data[KEY] = activeStore(OLLAMA, { enabled: true, rev: 2 })[KEY];
  await fb.fireChanged();
  await flush();

  assert.equal(doc.el("composer").hidden, false);
  assert.equal(doc.activeElement?.id, "question");
});

test("a11y: a state change does not steal focus that is not in the section being hidden", async () => {
  const sf = streamingFetch();
  const { doc, fb } = await openSidebarPage({ fetch: sf.fetch, stored: STORED });
  // Nothing focused (focus is in the browser's own UI, or on <body>).
  fb.data[KEY] = activeStore(OLLAMA, { enabled: false, rev: 2 })[KEY];
  await fb.fireChanged();
  await flush();
  assert.equal(doc.el("composer").hidden, true);
  assert.equal(doc.activeElement, null, "focus is not pulled into the panel");
});
