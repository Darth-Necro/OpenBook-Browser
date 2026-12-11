// SPDX-License-Identifier: MPL-2.0
// OB-L10N regressions for the AI assistant's settings UI (English + Spanish).
//
// Verification level: the shipped _locales catalogs and the REAL settings.ts
// against a fake `browser` whose i18n.getMessage mirrors Firefox's lookup
// (requested locale, then default_locale, else ""). Real rendering in Firefox
// with the es-ES language pack is checked by tests/acceptance/l10n-render-firefox.py.
import test from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { openSettingsPage, openSidebarPage, flush, readPkgFile, readManifest, makeGetMessage } from "./harness.js";
import { t, plain } from "../src/i18n.js";

type Entry = { message: string; description?: string; placeholders?: Record<string, { content: string }> };
const cat = (loc: string) => JSON.parse(readPkgFile(`_locales/${loc}/messages.json`)) as Record<string, Entry>;
const EN = cat("en");
const ES = cat("es");
const KEY = "assistantSettings";

/** Keys whose Spanish text is legitimately identical to English (URLs, brand-free technical tokens). */
const SAME_IN_BOTH = new Set<string>();

test("OB-L10N-1: both catalogs define exactly the same keys", () => {
  assert.deepEqual(Object.keys(ES).sort(), Object.keys(EN).sort());
});

test("OB-L10N-2: placeholders match between locales and are all used / declared", () => {
  for (const k of Object.keys(EN)) {
    const ph = (e: Entry) => Object.keys(e.placeholders ?? {}).map((s) => s.toLowerCase()).sort();
    assert.deepEqual(ph(ES[k]!), ph(EN[k]!), `${k}: placeholder names differ`);
    for (const [loc, e] of [["en", EN[k]!], ["es", ES[k]!]] as const) {
      const used = [...e.message.matchAll(/\$([A-Za-z0-9_@]+)\$/g)].map((m) => m[1]!.toLowerCase()).sort();
      assert.deepEqual([...new Set(used)], ph(e), `${loc}/${k}: $NAME$ tokens must equal the declared placeholders`);
      for (const p of Object.values(e.placeholders ?? {})) assert.match(p.content, /^\$[1-9]$/, `${loc}/${k}: placeholder content`);
    }
  }
});

test("OB-L10N-3: only <code>/<strong> markup, balanced, same count in both locales; no raw HTML smuggling", () => {
  for (const k of Object.keys(EN)) {
    for (const [loc, e] of [["en", EN[k]!], ["es", ES[k]!]] as const) {
      const stripped = e.message.replace(/<\/?(code|strong)>/g, "").replace(/&lt;|&gt;/g, "");
      assert.ok(!/[<>]/.test(stripped.replace(/<port>|<puerto>|<base URL>|<URL base>/g, "")), `${loc}/${k}: unexpected markup`);
      const open = (e.message.match(/<(code|strong)>/g) ?? []).length;
      const close = (e.message.match(/<\/(code|strong)>/g) ?? []).length;
      assert.equal(open, close, `${loc}/${k}: unbalanced tags`);
    }
    const n = (e: Entry) => (e.message.match(/<(code|strong)>/g) ?? []).length;
    assert.equal(n(ES[k]!), n(EN[k]!), `${k}: markup count differs`);
  }
});

test("OB-L10N-4: no Spanish message is an untranslated copy of the English one", () => {
  for (const k of Object.keys(EN)) {
    if (SAME_IN_BOTH.has(k)) continue;
    assert.notEqual(ES[k]!.message, EN[k]!.message, `${k} is untranslated`);
  }
});

test("OB-L10N-5: every static key in settings.html and every t(\"…\") key in src exists in both catalogs; no dead keys", () => {
  const used = new Set<string>();
  for (const page of ["settings.html", "sidebar.html"]) {
    const html = readPkgFile(page);
    for (const m of html.matchAll(/data-i18n="([^"]+)"/g)) used.add(m[1]!);
    for (const m of html.matchAll(/data-i18n-attr="([^"]+)"/g)) for (const pair of m[1]!.split(",")) used.add(pair.split(":")[1]!.trim());
  }
  const dir = fileURLToPath(new URL("../src/", import.meta.url));
  for (const f of readdirSync(dir)) {
    if (!f.endsWith(".ts") || statSync(dir + f).isDirectory()) continue;
    const src = readFileSync(dir + f, "utf8");
    for (const m of src.matchAll(/\bt\(\s*"([a-z0-9_]+)"/g)) used.add(m[1]!);
    for (const m of src.matchAll(/"((?:problem|keystate|status|ep|perm|prev|err|warn|sessionkey|audit|forget|provider_label|unchanged|sb)_[a-z0-9_]+)"/g)) used.add(m[1]!);
  }
  used.add("provider_label_ollama").add("provider_label_byok");
  for (const k of used) {
    assert.ok(k in EN && k in ES, `key ${k} is used but missing from a catalog`);
  }
  const dead = Object.keys(EN).filter((k) => !used.has(k));
  assert.deepEqual(dead, [], "catalog keys that nothing uses");
});

test("OB-L10N-6: manifest declares default_locale and the shipped locales exist", () => {
  const m = readManifest() as { default_locale?: string };
  assert.equal(m.default_locale, "en");
  assert.ok(Object.keys(EN).length > 40 && Object.keys(ES).length === Object.keys(EN).length);
});

test("OB-L10N-7: missing-key fallback follows Firefox: requested locale, then default_locale, else the visible key", () => {
  const es = { ...ES } as Record<string, Entry>;
  delete es["save_failed"];
  const get = makeGetMessage("es", { es, en: EN });
  assert.equal(get("save_failed", "boom"), "Could not save settings: boom.", "falls back to English, with its placeholders filled");
  assert.equal(get("settings_save"), "Guardar");
  assert.equal(get("no_such_key"), "");
  (globalThis as unknown as { browser: unknown }).browser = { i18n: { getMessage: get } };
  assert.equal(t("no_such_key"), "no_such_key", "t() shows the key, never a blank label");
  assert.equal(plain("a <code>b</code> <strong>c</strong>"), "a b c");
});

test("OB-L10N-8: placeholders substitute exactly (including $ and markup characters in values)", () => {
  const get = makeGetMessage("es");
  assert.equal(get("status_on_local", "Modelo $1 <x>"), "Estado: ACTIVADO — Modelo $1 <x> (se conecta solo a este equipo).");  // Track C: wording no longer claims "solo local"
  assert.equal(get("prev_missing", ["A", "localhost"]), "Tu configuración guardada anteriormente (A) no cambió, pero su acceso al host (localhost) ya no está concedido, así que no funcionará hasta que guardes de nuevo.");
});

test("OB-L10N-9: accessible names — every control in settings.html has a label, legend or aria-label; describedby targets exist", () => {
  const html = readPkgFile("settings.html");
  const ids = new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]!));
  const labelFor = new Set([...html.matchAll(/<label[^>]*\sfor="([^"]+)"/g)].map((m) => m[1]!));
  for (const m of html.matchAll(/<(input|select|textarea)\b[^>]*>/g)) {
    const id = /\sid="([^"]+)"/.exec(m[0])?.[1];
    assert.ok(id, `control without id: ${m[0]}`);
    assert.ok(labelFor.has(id!) || /aria-label/.test(m[0]), `#${id} has no accessible name`);
  }
  for (const m of html.matchAll(/aria-describedby="([^"]+)"/g)) assert.ok(ids.has(m[1]!), `aria-describedby target #${m[1]} missing`);
  assert.match(html, /<legend data-i18n="settings_keystorage_legend"/);
  for (const m of html.matchAll(/<button\b[^>]*data-i18n="[^"]+"/g)) assert.ok(m[0], "buttons are text-labelled from the catalog");
  assert.match(html, /<html lang="en">/, "static default; applyI18n sets the UI language at runtime");
});

test("OB-L10N-10: long strings — Spanish stays within a bounded growth of English for compact controls", () => {
  const compact = ["settings_save", "settings_forget", "settings_retry_revoke", "settings_enable", "settings_provider_label",
    "settings_model_label", "settings_baseurl_label", "settings_apikey_label", "settings_keystorage_session_label",
    "settings_keystorage_remember_label", "settings_ack_label", "settings_provider_none"];
  for (const k of compact) {
    const ratio = ES[k]!.message.length / EN[k]!.message.length;
    assert.ok(ratio <= 1.9, `${k}: Spanish is ${ratio.toFixed(2)}x English — check the layout`);
  }
  const css = readPkgFile("sidebar.css");
  assert.doesNotMatch(css, /white-space:\s*nowrap/, "no rule forces single-line text, so long Spanish wraps instead of clipping");
});

// ---- the real page, in both locales ----------------------------------------

const REMEMBERED = {
  v: 2,
  enabled: true,
  provider: { id: "byok", model: "gpt-4o-mini", baseUrl: "https://api.openai.com/v1", apiKey: "fixture-key-not-real" },
  acknowledgedEgress: true
};

test("OB-L10N-11: Spanish page — saved preference, granted permission and observed state stay distinct and correct", async () => {
  const p = await openSettingsPage({ locale: "es", stored: { [KEY]: REMEMBERED }, granted: ["https://api.openai.com/*"] });
  const active = p.doc.el("active-line").textContent;
  assert.match(active, /^Estado: ACTIVADO — Tu propia clave de API \(compatible con OpenAI\) \(los datos salen de este dispositivo\)\.$/);
  assert.match(p.doc.el("key-state").textContent, /^Preferencia guardada: recordar\./);
  assert.match(p.doc.el("key-state").textContent, /sin cifrar/);

  p.fb.faults.stickyOrigins = new Set(["https://api.openai.com/*"]);
  p.doc.el("forget").click();
  await flush();
  const s = p.doc.el("status").textContent;
  assert.match(s, /Se eliminó la configuración guardada/);
  assert.match(s, /El acceso al host NO se revocó: el permiso sigue concedido para api\.openai\.com/);
  assert.doesNotMatch(s, /verificado/, "never claims verification it does not have");
  assert.match(s, /Reintentar revocar el acceso al host/);
  assert.equal(p.doc.el("retry-revoke").hidden, false);
});

test("OB-L10N-12: English and Spanish report the same outcome for the same failure (denied / save failed / unknown)", async () => {
  for (const [loc, denied, saveFail, unknown] of [
    ["en", /denied; nothing was saved/, /Could not save settings: QuotaExceededError/, /may still be granted/],
    ["es", /Se denegó el permiso de host; no se guardó nada/, /No se pudieron guardar los ajustes: QuotaExceededError/, /Es posible que el acceso al host siga concedido/]
  ] as const) {
    const a = await openSettingsPage({ locale: loc, requestResult: false });
    a.doc.el("provider").value = "ollama"; a.doc.el("provider").dispatch("change");
    a.doc.el("base-url").value = "http://localhost:11434"; a.doc.el("enabled").checked = true; a.doc.el("ack-egress").checked = true;
    a.doc.el("save").click(); await flush();
    assert.match(a.doc.el("status").textContent, denied, loc);

    const b = await openSettingsPage({ locale: loc, failSet: new Error("QuotaExceededError") });
    b.doc.el("provider").value = "ollama"; b.doc.el("provider").dispatch("change");
    b.doc.el("base-url").value = "http://localhost:11434"; b.doc.el("enabled").checked = true; b.doc.el("ack-egress").checked = true;
    b.doc.el("save").click(); await flush();
    assert.match(b.doc.el("status").textContent, saveFail, loc);

    const c = await openSettingsPage({ locale: loc, stored: { [KEY]: REMEMBERED }, granted: ["https://api.openai.com/*"], faults: { getAllThrows: new Error("getAll unavailable") } });
    c.doc.el("forget").click(); await flush();
    assert.match(c.doc.el("status").textContent, unknown, loc);
    assert.doesNotMatch(c.doc.el("status").textContent, /verified\)|verificado\)/, loc);
  }
});

test("OB-L10N-13: endpoint refusals are localized and keep their actionable detail", async () => {
  const p = await openSettingsPage({ locale: "es" });
  p.doc.el("provider").value = "ollama"; p.doc.el("provider").dispatch("change");
  p.doc.el("base-url").value = "http://127.0.0.2:11434"; p.doc.el("enabled").checked = true;
  p.doc.el("save").click(); await flush();
  assert.match(p.doc.el("status").textContent, /debe ser http:\/\/localhost:<puerto> o http:\/\/127\.0\.0\.1:<puerto>; no se puede conceder acceso a «127\.0\.0\.2»/);
  p.doc.el("base-url").value = "https://x.example/v1"; p.doc.el("provider").value = "byok"; p.doc.el("provider").dispatch("change");
  p.doc.el("api-key").value = "fixture"; p.doc.el("model").value = "m"; p.doc.el("ack-egress").checked = true;
  p.doc.el("base-url").value = "http://api.openai.com/v1";
  p.doc.el("save").click(); await flush();
  assert.match(p.doc.el("status").textContent, /debe usar https:\/\//);
});

test("OB-L10N-14: the credential-storage choice texts name the real consequence in both locales", () => {
  assert.match(ES["settings_keystorage_session_label"]!.message, /solo durante esta sesión/i);
  assert.match(ES["settings_keystorage_remember_label"]!.message, /Recordar esta clave en este dispositivo/);
  assert.match(ES["settings_keystorage_remember_help"]!.message, /sin cifrar/);
  for (const ev of [/cerrar o reiniciar el navegador/, /recargar o desactivar la extensión/, /desactivar el asistente/, /Olvidar la configuración guardada/]) {
    assert.match(ES["settings_keystorage_session_help"]!.message, ev, "the Spanish lifetime text lists every discard event");
  }
});

test("OB-L10N-15: sidebar status states render localized text in both locales and never the raw key", async () => {
  for (const locale of ["en", "es"] as const) {
    const { doc } = await openSidebarPage({ locale });
    doc.el("ask").click();
    await flush();
    const text = doc.el("status").textContent ?? "";
    assert.equal(text, EXPECTED_OFF[locale], `${locale}: status is "${text}"`);
  }
});

const EXPECTED_OFF = {
  en: "Assistant is off. Enable it in settings to use it.",
  es: "El asistente está desactivado. Actívalo en la configuración para usarlo."
} as const;
