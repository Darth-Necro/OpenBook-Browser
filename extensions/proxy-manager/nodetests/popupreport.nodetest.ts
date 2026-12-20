// SPDX-License-Identifier: MPL-2.0
// Stream A3 / review 2 D4 + reply ordering. COMPONENT-LEVEL: drives the REAL popup
// controller (src/popup.ts) and options controller (src/options.ts) against fake
// documents/ports; not evidence about an installed browser.
//   * the popup's WebRTC and DNS lines describe what is KNOWN, not the configuration:
//     "peer connections disabled" only when the background reports the effective
//     value verified; the DNS line never claims a preference the extension cannot read;
//   * an older reply to an overlapping command can never overwrite a newer state.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { installFakeI18n, loadCatalog } from "./i18nfake.js";
import { wireOptions, type OptionsView, type OptionsPort, type StateResponse } from "../src/options.js";

const html = readFileSync(fileURLToPath(new URL("../popup.html", import.meta.url)), "utf8");

type Listener = (ev: { type: string; preventDefault(): void }) => void;
class El {
  value = ""; checked = false; textContent = ""; hidden = false; className = "";
  private readonly listeners = new Map<string, Listener[]>();
  constructor(readonly id: string) {}
  addEventListener(type: string, cb: Listener): void { this.listeners.set(type, [...(this.listeners.get(type) ?? []), cb]); }
  fire(type: string): void { for (const cb of this.listeners.get(type) ?? []) cb({ type, preventDefault() {} }); }
}
class Doc {
  els = new Map<string, El>();
  private readonly listeners: Listener[] = [];
  reset(): void { this.els = new Map([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => [m[1], new El(m[1])])); }
  getElementById(id: string): El | null { return this.els.get(id) ?? null; }
  addEventListener(_t: string, cb: Listener): void { this.listeners.push(cb); }
  el(id: string): El { const e = this.els.get(id); assert.ok(e, `no #${id}`); return e; }
  load(): void { for (const cb of this.listeners) cb({ type: "DOMContentLoaded", preventDefault() {} }); }
}

const P = { type: "socks", host: "127.0.0.1", port: 9050, proxyDNS: true, checkUrl: "https://c.test/" };
const st = (over: Record<string, unknown> = {}) => ({
  schemaVersion: 2, connectionChoice: "proxy", proxy: P, proxyEnabled: true, killSwitch: true,
  health: "healthy", consecutiveFailures: 0, webRtcControlFailed: false, ...over
});

const doc = new Doc();
let reply: (msg: { cmd: string }) => Promise<unknown> | unknown = () => ({ ok: true, state: st() });
(globalThis as unknown as { document: unknown }).document = doc;
(globalThis as unknown as { browser: unknown }).browser = { runtime: { sendMessage: async (m: { cmd: string }) => reply(m) } };
installFakeI18n("en");
const settle = async (): Promise<void> => { for (let i = 0; i < 8; i++) await new Promise<void>((r) => setImmediate(r)); };

async function openPopup(first: unknown): Promise<Doc> {
  doc.reset();
  reply = () => first;
  await import("../src/popup.js");
  doc.load();
  await settle();
  return doc;
}

test("D4: WebRTC line says 'disabled' only when the effective value is verified", async () => {
  const d = await openPopup({ ok: true, state: st(), status: "protected", webRtcVerified: true });
  assert.match(d.el("ctl-webrtc").textContent, /peer connections disabled/);
  assert.doesNotMatch(d.el("ctl-webrtc").textContent, /NOT verified/);
});

test("D4: WebRTC line reflects an UNVERIFIED control (reported by the background) while the pill says blocked", async () => {
  const d = await openPopup({ ok: true, state: st({ webRtcControlFailed: true }), status: "blocked", webRtcVerified: false });
  const line = d.el("ctl-webrtc").textContent;
  assert.match(line, /NOT verified/);
  assert.doesNotMatch(line, /peer connections disabled \(/);
  assert.doesNotMatch(line, /no IP leak/i);
});

test("D4: a verified-looking state whose background says unverified is shown unverified (effective, not configured)", async () => {
  const d = await openPopup({ ok: true, state: st({ webRtcControlFailed: false }), status: "unverified", webRtcVerified: false });
  assert.match(d.el("ctl-webrtc").textContent, /NOT verified/);
});

test("D4: DNS line states the request, never a preference the extension cannot read", async () => {
  const socks = await openPopup({ ok: true, state: st(), status: "protected", webRtcVerified: true });
  const a = socks.el("ctl-dns").textContent;
  assert.match(a, /requested/);
  assert.match(a, /not independently verified/);
  const http = await openPopup({ ok: true, state: st({ proxy: { ...P, type: "http", proxyDNS: false } }), status: "protected", webRtcVerified: true });
  const b = http.el("ctl-dns").textContent;
  assert.match(b, /does not request/);
  for (const line of [a, b]) {
    assert.doesNotMatch(line, /pref/i, "the extension cannot read the resolver preference");
    assert.doesNotMatch(line, /no (IP )?leak|protected/i);
  }
});

test("ADR-0058: a profile that has not chosen is told it is blocked until it chooses", async () => {
  const unset = st({ connectionChoice: "unset", proxy: null, proxyEnabled: false, health: "unknown" });
  const d = await openPopup({ ok: true, state: unset, status: "blocked", baseRoute: { wanted: "blocked", verified: "blocked", inPlace: true } });
  assert.match(d.el("status-text").textContent, /^Blocked until you choose/);
  assert.match(d.el("status").className, /status-blocked/);
});

test("ADR-0058: normal browsing whose start-up block could not be lifted is shown blocked, with that reason", async () => {
  const normal = st({ connectionChoice: "normal", proxy: null, proxyEnabled: false, killSwitch: false, health: "unknown" });
  const d = await openPopup({ ok: true, state: normal, status: "blocked", baseRoute: { wanted: "direct", verified: "blocked", inPlace: false } });
  assert.match(d.el("status-text").textContent, /start-up block could not be confirmed or lifted/);
  assert.doesNotMatch(d.el("status").className, /status-direct/);
  // The same state with the route in place is plain direct browsing.
  const ok = await openPopup({ ok: true, state: normal, status: "direct", baseRoute: { wanted: "direct", verified: "direct", inPlace: true } });
  assert.match(ok.el("status").className, /status-direct/);
});

test("D4: the shipped catalogs (en and es) carry no unverified 'no IP leak' claim and no pref claim in the leak-control lines", () => {
  for (const loc of ["en", "es"]) {
    const cat = loadCatalog(loc);
    for (const k of ["ctl_webrtc_off", "ctl_webrtc_unverified", "ctl_dns_proxy", "ctl_dns_local"]) {
      assert.ok(cat[k], `${loc}:${k} exists`);
      assert.doesNotMatch(cat[k]!.message, /no IP leak|sin fuga|pref|preferencia/i, `${loc}:${k}`);
    }
  }
});

test("reply ordering: an OLDER popup reply arriving after a NEWER one does not overwrite it", async () => {
  await openPopup({ ok: true, state: st(), status: "protected", webRtcVerified: true });
  const resolvers: Array<(v: unknown) => void> = [];
  reply = () => new Promise((res) => resolvers.push(res));
  doc.el("killswitch").checked = false;
  doc.el("killswitch").fire("change"); // older command (#1)
  doc.el("probe").fire("click"); // newer command (#2)
  await settle();
  assert.equal(resolvers.length, 2);
  // The newer reply lands first, the older one last.
  resolvers[1]!({ ok: true, state: st({ killSwitch: false }), status: "protected", webRtcVerified: true });
  await settle();
  assert.equal(doc.el("killswitch").checked, false);
  resolvers[0]!({ ok: true, state: st({ killSwitch: true }), status: "blocked", webRtcVerified: false });
  await settle();
  assert.equal(doc.el("killswitch").checked, false, "the stale reply must not repaint the kill switch");
  assert.doesNotMatch(doc.el("status").className, /status-blocked/, "nor the pill");
  assert.match(doc.el("ctl-webrtc").textContent, /disabled/, "nor the WebRTC line");
});

class FakeView implements OptionsView {
  vals: Record<string, string> = {}; checks: Record<string, boolean> = {}; texts: Record<string, string> = {}; err = "";
  getValue(id: string) { return this.vals[id] ?? ""; }
  setValue(id: string, v: string) { this.vals[id] = v; }
  getChecked(id: string) { return this.checks[id] ?? false; }
  setChecked(id: string, c: boolean) { this.checks[id] = c; }
  setText(id: string, t: string) { this.texts[id] = t; }
  setError(m: string) { this.err = m; }
  clearError() { this.err = ""; }
  submit: () => void = () => {}; ks: () => void = () => {}; normal: () => void = () => {};
  onSubmit(cb: () => void) { this.submit = cb; }
  onKillSwitchToggle(cb: () => void) { this.ks = cb; }
  onChooseNormal(cb: () => void) { this.normal = cb; }
}

test("reply ordering: an OLDER options reply arriving after a NEWER one does not overwrite it", async () => {
  const view = new FakeView();
  const resolvers: Array<(v: StateResponse) => void> = [];
  const port: OptionsPort = { send: () => new Promise<StateResponse>((res) => resolvers.push(res)) };
  const w = wireOptions(view, port);
  void w.refresh(); // #1 getState
  view.checks["killswitch"] = true;
  view.ks(); // #2 setKillSwitch
  await settle();
  assert.equal(resolvers.length, 2);
  const mk = (killSwitch: boolean, status: string): StateResponse => ({ ok: true, state: st({ killSwitch }) as never, status, mode: "x" });
  resolvers[1]!(mk(true, "protected"));
  await settle();
  assert.equal(view.checks["killswitch"], true);
  resolvers[0]!(mk(false, "blocked"));
  await settle();
  assert.equal(view.checks["killswitch"], true, "stale getState reply must not repaint");
  assert.match(view.texts["mode"]!, /protected/);
});
