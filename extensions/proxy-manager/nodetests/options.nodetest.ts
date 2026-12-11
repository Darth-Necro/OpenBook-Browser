// SPDX-License-Identifier: MPL-2.0
// OBT4-07: "Configure Proxy" targets a REAL, manifest-declared options page.
//   * manifest.json declares options_ui -> options.html, and options.html loads
//     dist/options.js as an ES module (matching welcome.html/popup.html).
//   * The welcome wiring AWAITS openOptionsPage(): a successful open resolves; a
//     REJECTED open (e.g. an undeclared page in a manifest-faithful mock) is
//     surfaced as a recoverable error with NO unhandled rejection.
//   * The options controller renders + edits the PERSISTED proxy config + kill
//     switch through the same message protocol the popup uses.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { wireWelcome, type WelcomeRoot } from "../src/welcome.js";
import { installFakeI18n } from "./i18nfake.js";
installFakeI18n("en");
import {
  readForm, renderState, wireOptions,
  type OptionsView, type OptionsPort, type StateResponse
} from "../src/options.js";
import type { ProxyManagerState } from "../src/types.js";

const tick = () => new Promise<void>((r) => setTimeout(() => r(), 0));

class FakeButton {
  handler: (() => void) | null = null;
  addEventListener(_t: "click", cb: () => void): void { this.handler = cb; }
  click(): void { this.handler?.(); }
}
function fakeRoot() {
  const start = new FakeButton(); const configure = new FakeButton();
  const root: WelcomeRoot = { getButton: (id) => (id === "start-browsing" ? start : configure) };
  return { root, configure };
}

test("manifest declares options_ui pointing at a packaged options.html", () => {
  const mani = JSON.parse(readFileSync(fileURLToPath(new URL("../manifest.json", import.meta.url)), "utf8"));
  assert.ok(mani.options_ui, "manifest must declare options_ui");
  assert.equal(mani.options_ui.page, "options.html", "options_ui must point at the shipped page");
});

test("options.html loads dist/options.js as an ES module and has an error surface", () => {
  const html = readFileSync(fileURLToPath(new URL("../options.html", import.meta.url)), "utf8");
  assert.match(html, /<script\s+type="module"\s+src="dist\/options\.js"><\/script>/,
    "options.html must load dist/options.js as an ES module");
  assert.ok(html.includes('id="options-error"'), "options.html must have an error surface");
  assert.ok(html.includes('id="proxy-form"') && html.includes('id="killswitch"'),
    "options.html must expose the proxy form + kill switch");
});

test("OBT4-07: Configure Proxy AWAITS a successful open (resolves, no error)", async () => {
  const { root, configure } = fakeRoot();
  let opened = 0; let errored = 0;
  wireWelcome(root, {
    sendMessage: async () => ({ ok: true, state: { connectionChoice: "normal", killSwitch: false } }),
    openProxyConfig: async () => { opened++; }, // resolves like a declared page
    done: () => {},
    onError: () => { errored++; },
    setPending: () => {}
  });
  configure.click();
  await tick(); await tick();
  assert.equal(opened, 1, "the options page open is invoked");
  assert.equal(errored, 0, "a successful open shows no error");
});

test("OBT4-07: a REJECTED open is surfaced (recoverable), no unhandled rejection", async () => {
  const { root, configure } = fakeRoot();
  let errorShown: string | null = null;
  // Fail on an unhandled rejection: the whole point is that we AWAIT + catch.
  const onUnhandled = (e: unknown) => { throw new Error("unhandled rejection: " + String(e)); };
  process.on("unhandledRejection", onUnhandled);
  try {
    wireWelcome(root, {
      sendMessage: async () => ({ ok: true, state: { connectionChoice: "normal", killSwitch: false } }),
      openProxyConfig: () => Promise.reject(new Error("No such options page")), // manifest-faithful reject
      done: () => {},
      onError: (msg) => { errorShown = msg; },
      setPending: () => {}
    });
    configure.click();
    await tick(); await tick(); await tick();
    assert.ok(errorShown, "a failed open must surface a recoverable error");
    assert.match(String(errorShown), /proxy settings/i);
  } finally {
    process.removeListener("unhandledRejection", onUnhandled);
  }
});

// --- Options controller: renders + edits persisted state --------------------
function fakeView(initial: Record<string, string>, checks: Record<string, boolean>) {
  const values = { ...initial };
  const checked = { ...checks };
  const texts: Record<string, string> = {};
  let error = ""; let errorHidden = true;
  let submitCb: (() => void) | null = null;
  let toggleCb: (() => void) | null = null;
  const view: OptionsView = {
    getValue: (id) => values[id] ?? "",
    setValue: (id, v) => { values[id] = v; },
    getChecked: (id) => checked[id] ?? false,
    setChecked: (id, c) => { checked[id] = c; },
    setText: (id, t) => { texts[id] = t; },
    setError: (m) => { error = m; errorHidden = false; },
    clearError: () => { error = ""; errorHidden = true; },
    onSubmit: (cb) => { submitCb = cb; },
    onKillSwitchToggle: (cb) => { toggleCb = cb; }
  };
  return {
    view, values, checked, texts,
    submit: () => submitCb?.(),
    toggle: () => toggleCb?.(),
    get error() { return error; },
    get errorHidden() { return errorHidden; }
  };
}

test("renderState reflects the PERSISTED proxy config + kill switch", () => {
  const fv = fakeView({}, {});
  const state: ProxyManagerState = {
    schemaVersion: 2, connectionChoice: "proxy",
    proxy: { type: "socks", host: "127.0.0.1", port: 9050, proxyDNS: true, checkUrl: "https://c.test/" },
    proxyEnabled: true, killSwitch: true, health: "healthy", consecutiveFailures: 0, webRtcControlFailed: false
  };
  renderState(fv.view, { ok: true, state, mode: "proxy-active", corrupt: false });
  assert.equal(fv.values["host"], "127.0.0.1");
  assert.equal(fv.values["port"], "9050");
  assert.equal(fv.values["checkurl"], "https://c.test/");
  assert.equal(fv.checked["enabled"], true);
  assert.equal(fv.checked["killswitch"], true);
});

test("renderState on a corrupt/config-error state shows a fail-closed error (not direct)", () => {
  const fv = fakeView({}, {});
  const state: ProxyManagerState = {
    schemaVersion: 2, connectionChoice: "unset", proxy: null, proxyEnabled: false,
    killSwitch: true, health: "unknown", consecutiveFailures: 0, webRtcControlFailed: true
  };
  renderState(fv.view, { ok: true, state, mode: "config-error", corrupt: true });
  assert.equal(fv.errorHidden, false, "a corrupt state must surface an error");
  assert.match(fv.error, /fail-closed/i);
});

test("readForm validates locally; an invalid endpoint is rejected", () => {
  const bad = fakeView({ type: "socks", host: "", port: "0", checkurl: "" }, { enabled: true });
  const r1 = readForm(bad.view);
  assert.equal(r1.ok, false);
  const good = fakeView({ type: "socks", host: "127.0.0.1", port: "9050", checkurl: "" }, { enabled: true });
  const r2 = readForm(good.view);
  assert.equal(r2.ok, true);
  if (r2.ok) { assert.equal(r2.proxy?.host, "127.0.0.1"); assert.equal(r2.proxy?.proxyDNS, true); }
});

test("wireOptions sends setProxy through the port and re-renders on ok", async () => {
  const fv = fakeView({ type: "socks", host: "10.0.0.1", port: "1080", checkurl: "" }, { enabled: true, killswitch: true });
  const sent: unknown[] = [];
  const persisted: ProxyManagerState = {
    schemaVersion: 2, connectionChoice: "proxy",
    proxy: { type: "socks", host: "10.0.0.1", port: 1080, proxyDNS: true },
    proxyEnabled: true, killSwitch: true, health: "unknown", consecutiveFailures: 0, webRtcControlFailed: true
  };
  const port: OptionsPort = {
    send: async (m) => {
      sent.push(m);
      const r: StateResponse = { ok: true, state: persisted, mode: "proxy-connecting", corrupt: false };
      return r;
    }
  };
  wireOptions(fv.view, port);
  fv.submit();
  await tick(); await tick();
  assert.deepEqual(sent[0], { cmd: "setProxy", proxy: { type: "socks", host: "10.0.0.1", port: 1080, proxyDNS: true }, proxyEnabled: true });
});

test("wireOptions surfaces a background ok:false (e.g. failed persist) as an error", async () => {
  const fv = fakeView({ type: "socks", host: "10.0.0.1", port: "1080", checkurl: "" }, { enabled: true });
  const port: OptionsPort = {
    send: async () => ({ ok: false, error: "storage-write-failed" })
  };
  wireOptions(fv.view, port);
  fv.submit();
  await tick(); await tick();
  assert.equal(fv.errorHidden, false, "a background failure must be shown");
  assert.match(fv.error, /storage-write-failed/);
});

// --- Track C: the options page offers the explicit way back to normal browsing ----
test("Track C F3: options wires a 'use normal browsing' control that sends chooseNormal", async () => {
  const sent: string[] = [];
  let normalCb: (() => void) | null = null;
  const view: OptionsView = {
    getValue: () => "", setValue: () => undefined, getChecked: () => false, setChecked: () => undefined,
    setText: () => undefined, setError: () => undefined, clearError: () => undefined,
    onSubmit: () => undefined, onKillSwitchToggle: () => undefined,
    onChooseNormal: (cb) => { normalCb = cb; }
  };
  const port = { send: async (m: { cmd: string }) => { sent.push(m.cmd); return { ok: true }; } };
  wireOptions(view, port as never);
  assert.ok(normalCb, "the control is wired");
  (normalCb as () => void)();
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(sent, ["chooseNormal"]);
});

// --- Stream A2: the options status line names the real routing status ------------
import { describeConnection } from "../src/options.js";
test("A2: options describe the real status; pending/unavailable/corrupt/paused/unverified are never 'direct' or 'protected'", () => {
  const lines = new Set<string>();
  for (const status of ["pending", "unavailable", "corrupt", "paused", "unverified", "blocked"]) {
    const line = describeConnection({ ok: true, status, mode: "normal" });
    assert.doesNotMatch(line, /^(direct|protected)\b/, status);
    assert.ok(!lines.has(line), `${status} must read differently`);
    lines.add(line);
  }
  assert.match(describeConnection({ ok: true, status: "protected", pending: true }), /change is being saved/);
  assert.equal(describeConnection({ ok: true, mode: "proxy-active" }), "proxy-active", "older replies fall back to the mode");
});
