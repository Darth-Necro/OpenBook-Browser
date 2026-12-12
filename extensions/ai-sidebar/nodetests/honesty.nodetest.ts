// SPDX-License-Identifier: MPL-2.0
// OB6-HONESTY regression: the shipped text and the shipped manifest must match
// what the code actually does, and dead weight must be gone.
//
// These read the REAL shipped artefacts (manifest.json, README.md,
// settings.html, package.json) — the files that go into the XPI — not a copy.
import test from "node:test";
import assert from "node:assert/strict";
import { readManifest, readPkgFile } from "./harness.js";

const manifest = readManifest();
const readme = readPkgFile("README.md");
const settingsHtml = readPkgFile("settings.html");
const pkg = JSON.parse(readPkgFile("package.json")) as {
  scripts?: Record<string, string>;
  devDependencies?: Record<string, string>;
};

const optional = ((manifest["optional_permissions"] as string[]) ?? []).filter((p) => p.includes("://"));
const allowlistHosts = optional
  .filter((p) => p.startsWith("https://"))
  .map((p) => p.slice("https://".length).replace(/\/\*$/, ""));

// --- the panel must not open by itself -------------------------------------

test("invariant 5: the assistant panel does not open at install (open_at_install is false)", () => {
  // Firefox opens a sidebar_action panel when the extension is installed unless
  // the manifest says otherwise (default true). OpenBook installs this extension
  // for every new profile, so without the key the panel is on screen at the first
  // start although the assistant is off. The installed-candidate gate
  // (tests/acceptance/ai_provider_gate.py, `starts-off`) observes the same fact.
  const sa = manifest["sidebar_action"] as Record<string, unknown> | undefined;
  assert.ok(sa && typeof sa === "object", "manifest.json declares a sidebar_action");
  assert.strictEqual(sa!["open_at_install"], false, "sidebar_action.open_at_install must be the boolean false");
  assert.strictEqual(sa!["default_panel"], "sidebar.html", "the panel is still the shipped sidebar page");
});

// --- manifest CSP -----------------------------------------------------------

test("OB6-HONESTY: the manifest declares a connect-src CSP limited to loopback + the allowlist", () => {
  const csp = manifest["content_security_policy"];
  assert.equal(typeof csp, "string", "manifest.json must declare content_security_policy");
  const directives = new Map<string, string[]>();
  for (const part of (csp as string).split(";")) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (tokens.length === 0) continue;
    directives.set(tokens[0], tokens.slice(1));
  }
  // Firefox MV2 requires these two to stay at 'self'.
  assert.deepEqual(directives.get("script-src"), ["'self'"], "script-src must stay 'self'");
  assert.deepEqual(directives.get("object-src"), ["'self'"], "object-src must stay 'self'");

  const connect = directives.get("connect-src");
  assert.ok(connect && connect.length > 0, "connect-src must be declared");
  assert.ok(connect!.includes("'self'"), "the page's own moz-extension: resources stay reachable");

  for (const src of connect!) {
    if (src === "'self'") continue;
    assert.ok(!src.startsWith("*"), `connect-src must not contain a wildcard source: ${src}`);
    if (src.startsWith("https://")) {
      const host = src.slice("https://".length).replace(/:\*$/, "");
      assert.ok(
        allowlistHosts.includes(host),
        `connect-src host ${host} is not in the manifest's optional_permissions allowlist`
      );
    } else {
      assert.match(
        src,
        /^http:\/\/(localhost|127\.0\.0\.1)(:\*)?$/,
        `the only non-https connect-src sources are the canonical loopback endpoints, got ${src}`
      );
    }
  }
  // Every allowlisted host must actually be reachable once granted, or the
  // CSP would silently break a provider the UI offers.
  for (const host of allowlistHosts) {
    assert.ok(
      connect!.some((s) => s === `https://${host}` || s === `https://${host}:*`),
      `allowlisted host ${host} is missing from connect-src`
    );
  }
  for (const loop of ["http://localhost", "http://127.0.0.1"]) {
    assert.ok(
      connect!.some((s) => s === loop || s === `${loop}:*`),
      `${loop} is missing from connect-src`
    );
  }
});

test("OB6-HONESTY: the BYOK allowlist is exactly the 10 documented hosts", () => {
  assert.equal(allowlistHosts.length, 10, `expected 10 allowlisted hosts, got ${allowlistHosts.length}`);
});

// --- README -----------------------------------------------------------------

test("OB6-HONESTY: the README no longer overclaims that no origin is reachable", () => {
  assert.ok(
    !/cannot reach any origin out of the box even if code tried to/i.test(readme),
    "the 'cannot reach any origin even if code tried to' overclaim must be gone"
  );
  assert.match(
    readme,
    /host permission/i,
    "the honest restatement must talk about what host permissions actually gate"
  );
  assert.match(readme, /CORS/, "…namely cross-origin (CORS-bypassing) access");
});

test("OB6-HONESTY: the README documents every allowlisted BYOK host", () => {
  for (const host of allowlistHosts) {
    assert.ok(readme.includes(host), `README does not document the allowlisted host ${host}`);
  }
});

test("OB6-HONESTY: the README states the supported wire protocol explicitly", () => {
  assert.match(readme, /\/chat\/completions/, "the BYOK protocol must be named");
  assert.match(readme, /\/api\/chat/, "the Ollama protocol must be named");
  assert.match(readme, /Authorization: Bearer/i, "how the key is sent must be stated");
});

test("OB6-HONESTY: the README says what protected mode does to local-model traffic", () => {
  assert.match(
    readme,
    /proxy/i,
    "the README must state what OpenBook's proxy protection does to loopback requests"
  );
  assert.match(readme, /allow_hijacking_localhost|loopback/i);
});

test("OB6-HONESTY: the README says plainly that OpenBook does NOT encrypt the stored key", () => {
  assert.match(readme, /not encrypted|no(t| ) encrypt/i, "retention must be described honestly");
  assert.ok(
    !/OpenBook encrypts (your|the) (API )?key/i.test(readme),
    "no claim that OpenBook encrypts the key"
  );
});

test("OB6-HONESTY: the README Files list covers every shipped source file", () => {
  for (const f of [
    "src/confirmgate.ts",
    "src/providers/streaming.ts",
    "src/sidebar.ts",
    "src/settings.ts",
    "nodetests/"
  ]) {
    assert.ok(readme.includes(f), `README Files list is missing ${f}`);
  }
});

// --- settings page ----------------------------------------------------------

test("OB6-HONESTY: the settings page shows the allowlist and uses an allowlisted placeholder", () => {
  const ph = settingsHtml.match(/id="base-url"[^>]*placeholder="([^"]+)"/);
  assert.ok(ph, "the base URL input must keep a placeholder");
  const host = new URL(ph![1]).hostname;
  assert.ok(
    allowlistHosts.includes(host),
    `the placeholder ${ph![1]} points at ${host}, which is not grantable — it teaches a value that cannot work`
  );
  // The banner text now lives in the message catalogs: every shipped locale
  // must list every allowlisted host (a translation that drops one would hide it).
  for (const loc of ["en", "es"]) {
    const cat = JSON.parse(readPkgFile(`_locales/${loc}/messages.json`)) as Record<string, { message: string }>;
    for (const h of allowlistHosts) {
      assert.ok(cat["settings_allowlist"]!.message.includes(h), `[${loc}] the egress banner must list the allowlisted host ${h}`);
    }
  }
  assert.match(settingsHtml, /data-i18n="settings_allowlist"/, "the banner paragraph is bound to its message");
});

// --- bloat ------------------------------------------------------------------

test("OB6-HONESTY: the unused web-ext dev dependency and lint script are gone", () => {
  assert.equal(pkg.devDependencies?.["web-ext"], undefined, "web-ext was never run by any gate");
  assert.equal(pkg.scripts?.["lint"], undefined, "the lint script invoked the removed tool");
});

test("OB6-HONESTY: dead registry exports are gone", async () => {
  const registry = (await import("../src/registry.js")) as Record<string, unknown>;
  assert.equal(registry["KNOWN_PROVIDER_IDS"], undefined, "KNOWN_PROVIDER_IDS had no consumer");
  assert.equal(registry["isRejectedLoopback"], undefined, "isRejectedLoopback had no consumer");
});
