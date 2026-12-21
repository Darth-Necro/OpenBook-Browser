// SPDX-License-Identifier: MPL-2.0
// Keyboard accessibility regressions for the welcome page, the proxy settings
// page and the toolbar popup (ADR-0072). COMPONENT-LEVEL: the markup and CSS
// assertions read the shipped files; the behaviour assertions drive the real
// controllers (src/options.ts, src/popup.ts) against fakes. Each behaviour was
// first OBSERVED in the installed candidate driven by keyboard only; nothing in
// this file is itself evidence about an installed browser or a screen reader.
//
//   1. Focus ring: the default ring on a filled button was accent blue drawn
//      flush against the button's own blue.
//   2. Settings page: pressing Save changed nothing a user could perceive (the
//      connection line read "blocked (fail-closed)" before and after), and the
//      result of the health check that follows was never shown without a reload.
//   3. Popup: "Use normal browsing" hides itself when it succeeds; it had focus,
//      so keyboard focus fell back to <body>.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { installFakeI18n } from "./i18nfake.js";
import {
  wireOptions, renderStatus, FOLLOW_UP_MS,
  type OptionsView, type OptionsPort, type OptionsMessage, type StateResponse
} from "../src/options.js";
import type { ProxyManagerState } from "../src/types.js";

const read = (rel: string): string => readFileSync(fileURLToPath(new URL(`../${rel}`, import.meta.url)), "utf8");
const css = read("popup.css");
const optionsHtml = read("options.html");
const popupHtml = read("popup.html");
const tick = async (): Promise<void> => {
  for (let i = 0; i < 6; i++) await new Promise<void>((r) => setImmediate(r));
};

// --- 1. focus ring -------------------------------------------------------------
test("a11y: keyboard focus has its own visible ring on every page that uses popup.css", () => {
  const stripped = css.replace(/\/\*[\s\S]*?\*\//g, "");
  const m = stripped.match(/(?:^|})\s*:focus-visible\s*\{([^}]*)\}/);
  assert.ok(m, "popup.css needs a :focus-visible rule");
  const decl = m[1].replace(/\s+/g, " ");
  assert.match(decl, /outline:\s*2px solid var\(--fg\)/, "a solid ring in the text colour (contrasts with the page in both schemes)");
  assert.match(decl, /outline-offset:\s*2px/, "set off from the control, so it is not lost against a filled button");
  assert.doesNotMatch(stripped, /outline(-style)?:\s*(none|0)\b/, "no rule may remove the focus outline");
  for (const page of ["welcome.html", "options.html", "popup.html"]) {
    assert.match(read(page), /<link rel="stylesheet" href="popup\.css"/, `${page} must load the stylesheet with the ring`);
  }
});

// --- 2. settings page ----------------------------------------------------------
test("a11y: options.html has a polite status region for the save result and for health", () => {
  assert.match(optionsHtml, /<p id="save-status"[^>]*role="status"[^>]*aria-live="polite"/);
  assert.match(optionsHtml, /<p id="health"[^>]*role="status"[^>]*aria-live="polite"/);
  assert.match(optionsHtml, /<p id="mode"[^>]*role="status"[^>]*aria-live="polite"/);
  assert.match(optionsHtml, /<p id="options-error"[^>]*role="alert"/);
  // The save result follows the Save button in reading order.
  assert.ok(optionsHtml.indexOf('id="save-status"') > optionsHtml.indexOf('id="save"'));
});

const state = (o: Partial<ProxyManagerState> = {}): ProxyManagerState => ({
  schemaVersion: 2, connectionChoice: "proxy",
  proxy: { type: "socks", host: "127.0.0.1", port: 9050, proxyDNS: true, checkUrl: "https://c.test/" },
  proxyEnabled: true, killSwitch: true, health: "unknown", consecutiveFailures: 0, webRtcControlFailed: false,
  ...o
} as ProxyManagerState);

function fakeOptions(replies: { getState: () => StateResponse; setProxy: () => StateResponse }) {
  const values: Record<string, string> = { type: "socks", host: "127.0.0.1", port: "9050", checkurl: "https://c.test/" };
  const checked: Record<string, boolean> = { enabled: true, killswitch: true };
  const writes: Array<[string, string]> = [];   // every setText, in order: what a status region is told
  const saved: string[] = [];
  let error = "";
  let submit: (() => void) | null = null;
  let changed: (() => void) | null = null;
  const timers: Array<{ ms: number; cb: () => void }> = [];
  const sent: string[] = [];
  const view: OptionsView = {
    getValue: (id) => values[id] ?? "",
    setValue: (id, v) => { values[id] = v; },
    getChecked: (id) => checked[id] ?? false,
    setChecked: (id, c) => { checked[id] = c; },
    setText: (id, t) => { writes.push([id, t]); },
    setSaved: (m) => { saved.push(m); },
    setError: (m) => { error = m; },
    clearError: () => { error = ""; },
    onSubmit: (cb) => { submit = cb; },
    onKillSwitchToggle: () => {}
  };
  const port: OptionsPort = {
    send: async (msg: OptionsMessage) => {
      sent.push(msg.cmd);
      return msg.cmd === "setProxy" ? replies.setProxy() : replies.getState();
    }
  };
  const ctl = wireOptions(view, port, {
    subscribe: (cb) => { changed = cb; },
    schedule: (cb, ms) => { timers.push({ ms, cb }); }
  });
  return {
    ctl, values, writes, saved, timers, sent,
    get error() { return error; },
    submit: () => submit?.(),
    storageChanged: () => changed?.(),
    last: (id: string) => writes.filter(([i]) => i === id).at(-1)?.[1]
  };
}

test("a11y: a successful Save says so, even when the connection line does not change", async () => {
  const blocked: StateResponse = { ok: true, state: state(), status: "blocked", mode: "proxy-connecting" };
  const f = fakeOptions({ getState: () => blocked, setProxy: () => blocked });
  await f.ctl.refresh();
  assert.equal(f.last("mode"), "blocked (fail-closed)");

  f.submit();
  await tick();

  assert.equal(f.last("mode"), "blocked (fail-closed)", "the line a user could already read is unchanged");
  assert.equal(f.saved[0], "", "a previous result is cleared when a new save starts");
  assert.match(f.saved.at(-1) ?? "", /^Settings saved\./, "the save itself is announced");
  assert.match(f.saved.at(-1) ?? "", /check/i, "and the user is told a health check follows");
  assert.equal(f.error, "");
});

test("a11y: a REFUSED Save is not announced as saved", async () => {
  const ok: StateResponse = { ok: true, state: state(), status: "blocked" };
  const f = fakeOptions({ getState: () => ok, setProxy: () => ({ ok: false, error: "storage-write-failed" }) });
  await f.ctl.refresh();
  f.submit();
  await tick();
  assert.equal(f.error, "storage-write-failed");
  assert.deepEqual(f.saved, [""], "nothing but the clearing write");
  assert.equal(f.timers.length, 0, "no follow-up for a save that did not happen");
});

test("a11y: the health-check result that follows a Save is shown without a reload", async () => {
  let current: StateResponse = { ok: true, state: state(), status: "blocked" };
  const f = fakeOptions({ getState: () => current, setProxy: () => current });
  await f.ctl.refresh();
  f.submit();
  await tick();
  assert.deepEqual(f.timers.map((t) => t.ms), [...FOLLOW_UP_MS], "bounded follow-up checks are scheduled");

  // The background's probe succeeds a moment later; the user is typing meanwhile.
  current = { ok: true, state: state({ health: "healthy" }), status: "protected" };
  f.values["host"] = "10.9.9.9";
  const before = f.writes.length;
  f.timers[0]!.cb();
  await tick();

  assert.equal(f.last("mode"), "protected");
  assert.equal(f.last("health"), "Health: healthy — kill-switch ON (fail-closed)");
  assert.equal(f.values["host"], "10.9.9.9", "a status follow-up never overwrites what the user is typing");

  // A second follow-up with the same answer writes nothing: a status region
  // must not be re-announced for an unchanged state.
  const after = f.writes.length;
  assert.ok(after > before);
  f.timers[1]!.cb();
  await tick();
  assert.equal(f.writes.length, after);
});

test("a11y: a proxy that turns out to be unreachable is reported the same way", async () => {
  let current: StateResponse = { ok: true, state: state(), status: "blocked" };
  const f = fakeOptions({ getState: () => current, setProxy: () => current });
  await f.ctl.refresh();
  f.submit();
  await tick();
  current = { ok: true, state: state({ health: "failing" }), status: "blocked" };
  f.timers[0]!.cb();
  await tick();
  assert.equal(f.last("health"), "Health: failing — kill-switch ON (fail-closed)");
});

test("a11y: a stored-state change (storage.onChanged) refreshes the status lines", async () => {
  let current: StateResponse = { ok: true, state: state(), status: "blocked" };
  const f = fakeOptions({ getState: () => current, setProxy: () => current });
  await f.ctl.refresh();
  current = { ok: true, state: state({ health: "healthy" }), status: "protected" };
  f.storageChanged();
  await tick();
  assert.equal(f.last("mode"), "protected");
});

test("a11y: a failed status follow-up is silent (it never replaces the page's own error)", async () => {
  const ok: StateResponse = { ok: true, state: state(), status: "blocked" };
  let fail = false;
  const f = fakeOptions({ getState: () => (fail ? { ok: false, error: "x" } : ok), setProxy: () => ok });
  await f.ctl.refresh();
  fail = true;
  const before = f.writes.length;
  await f.ctl.refreshStatus();
  assert.equal(f.writes.length, before);
  assert.equal(f.error, "");
});

test("renderStatus writes only mode and health, and only on change", () => {
  const writes: string[] = [];
  const view = { setText: (id: string) => { writes.push(id); } } as unknown as OptionsView;
  const shown = new Map<string, string>();
  renderStatus(view, { ok: true, state: state(), status: "blocked" }, shown);
  assert.deepEqual(writes, ["mode", "health"]);
  renderStatus(view, { ok: true, state: state(), status: "blocked" }, shown);
  assert.deepEqual(writes, ["mode", "health"]);
  renderStatus(view, { ok: false }, shown);
  assert.deepEqual(writes, ["mode", "health"]);
});

// --- 3. popup: focus is not dropped when "Use normal browsing" hides itself -----
type Listener = (ev: { type: string; preventDefault(): void }) => void;
class El {
  value = ""; checked = false; textContent = ""; className = "";
  private _hidden = false;
  /** What had focus at the moment this element was hidden (null = it was not hidden yet). */
  focusWhenHidden: string | null | undefined = undefined;
  private readonly listeners = new Map<string, Listener[]>();
  constructor(readonly id: string, private readonly doc: Doc) {}
  get hidden(): boolean { return this._hidden; }
  set hidden(v: boolean) {
    if (v && !this._hidden) this.focusWhenHidden = this.doc.activeElement?.id ?? null;
    this._hidden = v;
    // What a browser does: a hidden element cannot keep focus.
    if (v && this.doc.activeElement === this) this.doc.activeElement = null;
  }
  focus(): void { if (!this._hidden) this.doc.activeElement = this; }
  addEventListener(type: string, cb: Listener): void {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), cb]);
  }
  fire(type: string): void {
    for (const cb of this.listeners.get(type) ?? []) cb({ type, preventDefault() {} });
  }
}
class Doc {
  els = new Map<string, El>();
  /** null stands for <body>: focus was dropped. */
  activeElement: El | null = null;
  private readonly listeners: Listener[] = [];
  reset(): void {
    this.els = new Map([...popupHtml.matchAll(/\sid="([^"]+)"/g)].map((m) => [m[1]!, new El(m[1]!, this)]));
    this.activeElement = null;
  }
  getElementById(id: string): El | null { return this.els.get(id) ?? null; }
  addEventListener(_t: string, cb: Listener): void { this.listeners.push(cb); }
  el(id: string): El {
    const e = this.els.get(id);
    assert.ok(e, `popup.html has no #${id}`);
    return e;
  }
  load(): void { for (const cb of this.listeners) cb({ type: "DOMContentLoaded", preventDefault() {} }); }
}
const doc = new Doc();
let popupReply: (msg: { cmd: string }) => unknown = () => ({ ok: true, state: state({ health: "healthy" }) });
(globalThis as unknown as { document: unknown }).document = doc;
(globalThis as unknown as { browser: unknown }).browser = {
  runtime: { sendMessage: async (msg: { cmd: string }) => popupReply(msg) }
};
installFakeI18n("en");

async function openPopup(): Promise<Doc> {
  doc.reset();
  popupReply = () => ({ ok: true, state: state({ health: "healthy" }), status: "protected" });
  await import("../src/popup.js");
  doc.load();
  await tick();
  assert.equal(doc.el("normal").hidden, false, "the way out is offered while a proxy profile is active");
  return doc;
}
const normalState = state({ connectionChoice: "normal", proxyEnabled: false, killSwitch: false });

test("a11y: 'Use normal browsing' pressed from the keyboard hands focus on before it hides", async () => {
  const d = await openPopup();
  popupReply = () => ({ ok: true, state: normalState, status: "direct" });
  d.el("normal").focus();
  d.el("normal").fire("click");
  await tick();

  assert.equal(d.el("normal").hidden, true, "the button hides once normal browsing is in force");
  assert.equal(d.el("normal").focusWhenHidden, "probe", "focus had already moved when the button was hidden");
  assert.equal(d.activeElement?.id, "probe", "focus is on the neighbouring control, not dropped to <body>");
  assert.equal(d.el("probe").hidden, false);
});

test("a11y: hiding the button does not move focus that was somewhere else", async () => {
  const d = await openPopup();
  popupReply = () => ({ ok: true, state: normalState, status: "direct" });
  d.el("host").focus();
  d.el("normal").fire("click");
  await tick();
  assert.equal(d.el("normal").hidden, true);
  assert.equal(d.activeElement?.id, "host");
});
