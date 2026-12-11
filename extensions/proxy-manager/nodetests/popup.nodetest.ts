// SPDX-License-Identifier: MPL-2.0
// Popup error recovery (accessibility). COMPONENT-LEVEL: drives the REAL popup
// controller (src/popup.ts) through its DOMContentLoaded entry point against a
// minimal fake document built from the ids in the shipped popup.html, with a
// fake browser.runtime. Not evidence about an installed browser.
//
// The defect this pins: when the background REFUSED a command ({ok:false}) or
// the message failed outright, the popup did nothing at all — no text, no
// change in any live region — so nobody, sighted or not, was told that the
// proxy or the kill switch had NOT been changed, and the kill-switch checkbox
// kept showing a value that was never applied.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { installFakeI18n } from "./i18nfake.js";

const html = readFileSync(fileURLToPath(new URL("../popup.html", import.meta.url)), "utf8");

type Listener = (ev: { type: string; preventDefault(): void }) => void;
class El {
  value = "";
  checked = false;
  textContent = "";
  hidden = false;
  className = "";
  private readonly listeners = new Map<string, Listener[]>();
  constructor(readonly id: string) {}
  addEventListener(type: string, cb: Listener): void {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), cb]);
  }
  fire(type: string): void {
    for (const cb of this.listeners.get(type) ?? []) cb({ type, preventDefault() {} });
  }
}
class Doc {
  els = new Map<string, El>();
  private readonly listeners: Listener[] = [];
  reset(): void {
    this.els = new Map([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => [m[1], new El(m[1])]));
  }
  getElementById(id: string): El | null {
    return this.els.get(id) ?? null;
  }
  addEventListener(_type: string, cb: Listener): void {
    this.listeners.push(cb);
  }
  el(id: string): El {
    const e = this.els.get(id);
    assert.ok(e, `popup.html has no #${id}`);
    return e;
  }
  load(): void {
    for (const cb of this.listeners) cb({ type: "DOMContentLoaded", preventDefault() {} });
  }
}

const baseState = {
  schemaVersion: 2,
  connectionChoice: "proxy",
  proxy: { type: "socks", host: "127.0.0.1", port: 9050, proxyDNS: true, checkUrl: "https://c.test/" },
  proxyEnabled: true,
  killSwitch: true,
  health: "healthy",
  consecutiveFailures: 0,
  webRtcControlFailed: false
};

type Reply = (msg: { cmd: string }) => unknown;
const doc = new Doc();
let reply: Reply = () => ({ ok: true, state: baseState });
const sent: string[] = [];
(globalThis as unknown as { document: unknown }).document = doc;
(globalThis as unknown as { browser: unknown }).browser = {
  runtime: {
    sendMessage: async (msg: { cmd: string }) => {
      sent.push(msg.cmd);
      return reply(msg);
    }
  }
};
installFakeI18n("en"); // after the browser fake above: it adds browser.i18n over it
const settle = async (): Promise<void> => {
  for (let i = 0; i < 6; i++) await new Promise<void>((r) => setImmediate(r));
};

/** Open the popup (fresh DOM) with a healthy background, then swap the reply. */
async function openPopup(next?: Reply): Promise<Doc> {
  doc.reset();
  sent.length = 0;
  reply = () => ({ ok: true, state: baseState });
  await import("../src/popup.js");
  doc.load();
  await settle();
  assert.equal(doc.el("form-error").textContent, "", "a healthy popup shows no error");
  if (next) reply = next;
  return doc;
}

test("popup a11y: the error region is an alert and the status is a live region", () => {
  assert.match(html, /<p id="form-error"[^>]*role="alert"/);
  assert.match(html, /<div id="status"[^>]*role="status"[^>]*aria-live="polite"/);
});

test("popup a11y: a REFUSED Apply is announced in the alert region", async () => {
  const d = await openPopup(() => ({ ok: false, error: "storage-write-failed", state: baseState }));
  d.el("host").value = "10.0.0.9"; // the user's correction-in-progress
  d.el("proxy-form").fire("submit");
  await settle();
  assert.match(d.el("form-error").textContent, /storage-write-failed/);
  assert.match(d.el("form-error").textContent, /not (applied|changed|saved)/i);
  assert.equal(d.el("host").value, "10.0.0.9", "a refusal must not wipe what the user typed");
});

test("popup a11y: a REFUSED kill-switch change is announced AND the checkbox shows the real state", async () => {
  // The user unticks the kill switch; the background refuses and reports that
  // the kill switch is still ON.
  const d = await openPopup(() => ({ ok: false, error: "storage-write-failed", state: baseState }));
  d.el("killswitch").checked = false;
  d.el("killswitch").fire("change");
  await settle();
  assert.match(d.el("form-error").textContent, /storage-write-failed/);
  assert.equal(d.el("killswitch").checked, true, "the checkbox must not keep showing a value that was never applied");
});

test("popup a11y: a REFUSED re-check is announced", async () => {
  const d = await openPopup(() => ({ ok: false, error: "invalid-request" }));
  d.el("probe").fire("click");
  await settle();
  assert.match(d.el("form-error").textContent, /invalid-request/);
});

test("popup a11y: a message that FAILS outright is announced, with no unhandled rejection", async () => {
  const onUnhandled = (e: unknown): never => {
    throw new Error("unhandled rejection: " + String(e));
  };
  process.on("unhandledRejection", onUnhandled);
  try {
    const d = await openPopup(() => {
      throw new Error("synthetic: background page is gone");
    });
    d.el("probe").fire("click");
    await settle();
    assert.match(d.el("form-error").textContent, /background page is gone/);
    d.el("killswitch").fire("change");
    await settle();
    assert.match(d.el("form-error").textContent, /background page is gone/);
  } finally {
    process.removeListener("unhandledRejection", onUnhandled);
  }
});

test("popup a11y: a failure to LOAD the state is announced instead of leaving the placeholder", async () => {
  doc.reset();
  reply = () => {
    throw new Error("synthetic: background page is gone");
  };
  await import("../src/popup.js");
  doc.load();
  await settle();
  assert.match(doc.el("form-error").textContent, /background page is gone/);
});

test("popup a11y: recovery — the next successful command clears the error", async () => {
  const d = await openPopup(() => ({ ok: false, error: "storage-write-failed", state: baseState }));
  d.el("proxy-form").fire("submit");
  await settle();
  assert.notEqual(d.el("form-error").textContent, "");

  reply = () => ({ ok: true, state: baseState });
  d.el("proxy-form").fire("submit");
  await settle();
  assert.equal(d.el("form-error").textContent, "", "a stale error must not outlive the retry that fixed it");
  assert.deepEqual(sent.filter((c) => c === "setProxy").length, 2);
});

test("popup a11y: local validation still wins and sends nothing", async () => {
  const d = await openPopup();
  sent.length = 0;
  d.el("host").value = "";
  d.el("port").value = "0";
  d.el("enabled").checked = true;
  d.el("proxy-form").fire("submit");
  await settle();
  assert.match(d.el("form-error").textContent, /valid host/i);
  assert.deepEqual(sent, [], "an invalid form is never sent to the background");
});

// --- Track C: status from the real routing decision; explicit way to normal ----
test("Track C F3: the popup shows the status the BACKGROUND derived from routing, not decideRequest(state)", async () => {
  // A state that decideRequest() alone calls healthy/protected, while routing
  // (latch / unacknowledged state) is blocking: the background says "blocked".
  const d = await openPopup(() => ({ ok: true, state: baseState, status: "blocked" }));
  d.el("probe").fire("click");
  await settle();
  assert.match(d.el("status").className, /status-blocked/);
  assert.doesNotMatch(d.el("status").className, /status-protected/);
});

test("Track C F3: a paused proxy is explained, and the normal-browsing control is offered and wired", async () => {
  const paused = { ...baseState, proxyEnabled: false, killSwitch: true };
  const d = await openPopup(() => ({ ok: true, state: paused, status: "blocked" }));
  d.el("probe").fire("click");
  await settle();
  assert.match(d.el("status-text").textContent, /switched off|desactivado/i);
  assert.equal(d.el("normal").hidden, false, "the way out of a blocked proxy profile is offered");
  sent.length = 0;
  d.el("normal").fire("click");
  await settle();
  assert.deepEqual(sent, ["chooseNormal"]);
});

test("Track C F3: the normal-browsing control is hidden when already browsing normally", async () => {
  const normal = { ...baseState, connectionChoice: "normal", proxyEnabled: false, proxy: null, killSwitch: false };
  const d = await openPopup(() => ({ ok: true, state: normal, status: "direct" }));
  d.el("probe").fire("click");
  await settle();
  assert.equal(d.el("normal").hidden, true);
});

// --- Stream A2: distinct, truthful states ---------------------------------------
test("A2: pending, unavailable, corrupt, paused and protected-unverified each render distinctly and never as direct/protected", async () => {
  const texts = new Map<string, string>();
  for (const status of ["pending", "unavailable", "corrupt", "paused", "unverified", "blocked"]) {
    const d = await openPopup(() => ({ ok: true, state: baseState, status }));
    d.el("probe").fire("click");
    await settle();
    assert.match(d.el("status").className, new RegExp(`status-${status}`));
    const text = d.el("status-text").textContent;
    assert.ok(text.length > 0 && !/^…$/.test(text), status);
    assert.doesNotMatch(text, /^(Protected \(|Direct)/, `${status} must not read as protected/direct`);
    for (const [other, t] of texts) assert.notEqual(t, text, `${status} and ${other} must read differently`);
    texts.set(status, text);
  }
});

test("A2: a change awaiting its write while the acknowledged route stays in force is flagged, not hidden", async () => {
  const d = await openPopup(() => ({ ok: true, state: baseState, status: "protected", pending: true }));
  d.el("probe").fire("click");
  await settle();
  assert.match(d.el("status").className, /status-protected/);
  assert.match(d.el("status-note").textContent, /being saved/i);
  reply = () => ({ ok: true, state: baseState, status: "protected", pending: false });
  d.el("probe").fire("click");
  await settle();
  assert.equal(d.el("status-note").textContent, "");
});
