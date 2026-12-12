// SPDX-License-Identifier: MPL-2.0
// OB-L10N regressions for the proxy manager's welcome page and popup (en + es).
//
// Verification level: shipped catalogs + the REAL welcome.ts against a fake
// `browser.i18n` that mirrors Firefox's lookup. Real rendering with the es-ES
// language pack is checked by tests/acceptance/l10n-render-firefox.py.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { wireWelcome, type WelcomeRoot } from "../src/welcome.js";
import { t } from "../src/i18n.js";
import { loadCatalog, makeGetMessage, installFakeI18n } from "./i18nfake.js";

const here = (rel: string) => fileURLToPath(new URL(`../${rel}`, import.meta.url));
const read = (rel: string) => readFileSync(here(rel), "utf8");
const EN = loadCatalog("en");
const ES = loadCatalog("es");

test("OB-L10N-PM-1: catalogs have identical keys, placeholders and markup; nothing untranslated", () => {
  assert.deepEqual(Object.keys(ES).sort(), Object.keys(EN).sort());
  for (const k of Object.keys(EN)) {
    const names = (e: (typeof EN)[string]) => Object.keys(e.placeholders ?? {}).map((s) => s.toLowerCase()).sort();
    assert.deepEqual(names(ES[k]!), names(EN[k]!), `${k}: placeholders differ`);
    for (const e of [EN[k]!, ES[k]!]) {
      const used = [...new Set([...e.message.matchAll(/\$([A-Za-z0-9_@]+)\$/g)].map((m) => m[1]!.toLowerCase()))].sort();
      assert.deepEqual(used, names(e), `${k}: $NAME$ tokens vs declared placeholders`);
      assert.equal((e.message.match(/<(code|strong)>/g) ?? []).length, (e.message.match(/<\/(code|strong)>/g) ?? []).length, `${k}: balanced tags`);
    }
    assert.notEqual(ES[k]!.message, EN[k]!.message, `${k} is untranslated`);
  }
});

test("OB-L10N-PM-2: every key used by the pages and sources exists; no dead keys; manifest default_locale", () => {
  const used = new Set<string>();
  for (const page of ["welcome.html", "popup.html"]) {
    const html = read(page);
    for (const m of html.matchAll(/data-i18n="([^"]+)"/g)) used.add(m[1]!);
    for (const m of html.matchAll(/data-i18n-attr="([^"]+)"/g)) for (const p of m[1]!.split(",")) used.add(p.split(":")[1]!.trim());
  }
  for (const f of ["src/welcome.ts", "src/popup.ts"]) {
    const src = read(f);
    for (const m of src.matchAll(/"((?:welcome|popup|status|ctl|state|health)_[a-z0-9_]+)"/g)) used.add(m[1]!);
  }
  for (const h of ["healthy", "degraded", "failing", "unknown"]) used.add(`health_${h}`); // t(`health_${state.health}`)
  for (const k of used) assert.ok(k in EN && k in ES, `${k} missing`);
  assert.deepEqual(Object.keys(EN).filter((k) => !used.has(k)), []);
  assert.equal(JSON.parse(read("manifest.json")).default_locale, "en");
  assert.ok(readdirSync(here("_locales")).sort().join() === "en,es");
});

test("OB-L10N-PM-3: health keys cover every HealthState", () => {
  const types = read("src/types.ts");
  const m = /HealthState = ([^;]+);/.exec(types)!;
  for (const h of [...m[1]!.matchAll(/"(\w+)"/g)].map((x) => x[1]!)) assert.ok(`health_${h}` in EN, h);
});

test("OB-L10N-PM-4: accessible names in welcome.html and popup.html; popup scope note names the browser-local limit", () => {
  for (const page of ["welcome.html", "popup.html"]) {
    const html = read(page);
    const labelFor = new Set([...html.matchAll(/<label[^>]*\sfor="([^"]+)"/g)].map((m) => m[1]!));
    for (const m of html.matchAll(/<(input|select)\b[^>]*>/g)) {
      const id = /\sid="([^"]+)"/.exec(m[0])?.[1];
      assert.ok(id && (labelFor.has(id) || /aria-label/.test(m[0])), `${page}: ${m[0]} has no accessible name`);
    }
  }
  assert.match(ES["popup_scope_note"]!.message, /proxy local del navegador/);
  assert.match(ES["popup_scope_note"]!.message, /no es una VPN/);
  assert.match(ES["welcome_not_vpn"]!.message, /no es una VPN y no oculta tu dirección IP/);
});

test("OB-L10N-PM-5: privacy-critical phrasing — blocked states say the CONNECTION is blocked and never read as protected", () => {
  for (const k of ["status_blocked", "status_blocked_nocheck", "status_blocked_webrtc", "status_blocked_unchosen", "status_blocked_route", "status_leaky"]) {
    assert.match(ES[k]!.message, /bloquead/i, `${k}`);
    assert.doesNotMatch(ES[k]!.message, /protegid/i, `${k} must not read as protected`);
  }
  assert.match(ES["status_blocked"]!.message, /^Conexión bloqueada/);
  assert.match(ES["status_partial"]!.message, /DNS se filtra/);
  assert.match(ES["status_protected"]!.message, /^Protegido/);
  assert.match(ES["status_direct"]!.message, /sin proxy/i);
});

test("OB-L10N-PM-6: fallback — a key missing in es falls back to English; missing everywhere shows the key", () => {
  const es = { ...ES };
  delete es["welcome_err_start"];
  const get = makeGetMessage("es", { es, en: EN });
  assert.equal(get("welcome_err_start"), EN["welcome_err_start"]!.message);
  (globalThis as unknown as { browser: unknown }).browser = { i18n: { getMessage: get } };
  assert.equal(t("nope_not_a_key"), "nope_not_a_key");
  installFakeI18n("en");
});

test("OB-L10N-PM-7: the real welcome controller shows localized errors in Spanish, and placeholders carry the reason", async () => {
  installFakeI18n("es");
  const shown: string[] = [];
  const click = { cb: (() => {}) as () => void };
  const root: WelcomeRoot = {
    getButton: (id) => ({ addEventListener: (_t: "click", cb: () => void) => { if (id === "configure-proxy") click.cb = cb; } })
  };
  wireWelcome(root, {
    sendMessage: async () => ({ ok: true }),
    openProxyConfig: () => Promise.reject(new Error("No such options page")),
    done: () => {},
    onError: (m) => shown.push(m),
    setPending: () => {}
  });
  click.cb();
  await new Promise((r) => setTimeout(r, 5));
  assert.deepEqual(shown, ["No se pudo abrir la configuración del proxy: No such options page"]);
  const shown2: string[] = [];
  wireWelcome(
    { getButton: (id) => ({ addEventListener: (_t: "click", cb: () => void) => { if (id === "start-browsing") setTimeout(cb, 0); } }) },
    { sendMessage: async () => { throw "x"; }, openProxyConfig: () => {}, done: () => {}, onError: (m) => shown2.push(m), setPending: () => {} }
  );
  await new Promise((r) => setTimeout(r, 10));
  assert.deepEqual(shown2, ["No se pudo iniciar la navegación normal. Inténtalo de nuevo."]);
  installFakeI18n("en");
});

test("OB-L10N-PM-8: placeholders in ctl_failclosed keep saved preference and observed health separate", () => {
  const get = makeGetMessage("es");
  assert.equal(get("ctl_failclosed", [get("state_on"), get("health_unknown")]), "Fail-closed: ACTIVADO; estado de salud: desconocido");
  assert.equal(makeGetMessage("en")("ctl_failclosed", ["off", "healthy"]), "Fail-closed: off — health healthy");
});

test("OB-L10N-PM-9: long strings wrap — the popup and welcome CSS never force a single line", () => {
  assert.doesNotMatch(read("popup.css"), /white-space:\s*nowrap/);
  const compact = ["welcome_start", "welcome_configure", "popup_apply", "popup_probe", "popup_type", "popup_host", "popup_port"];
  for (const k of compact) assert.ok(ES[k]!.message.length <= Math.max(2 * EN[k]!.message.length, 24), `${k} grows too much in Spanish`);
});
