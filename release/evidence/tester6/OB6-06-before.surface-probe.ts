// SPDX-License-Identifier: MPL-2.0
// OB6 home-surface fail-before probes, run against the UNMODIFIED sources of
// commit 80a3710. Each encodes the DESIRED behaviour at the real production
// entry point (the shipped manifest, the shipped background page, and the real
// HomeController.add()).
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { HomeController, type HomeStorageAdapter, type HomeElements } from "../src/home.js";
import type { Shortcut } from "../src/shortcuts.js";

const extDir = fileURLToPath(new URL("..", import.meta.url));
const manifest = JSON.parse(readFileSync(extDir + "/manifest.json", "utf8"));

class El {
  children: El[] = []; attrs: Record<string, string> = {}; className = ""; hidden = false; value = "";
  private _t = "";
  constructor(public tag: string) {}
  get firstChild(): El | null { return this.children[0] ?? null; }
  appendChild(c: El): void { this.children.push(c); }
  removeChild(c: El): void { this.children = this.children.filter((x) => x !== c); }
  setAttribute(k: string, v: string): void { this.attrs[k] = v; }
  getAttribute(k: string): string | null { return this.attrs[k] ?? null; }
  addEventListener(): void {}
  set textContent(v: string) { this._t = v; }
  get textContent(): string { return this._t; }
}
const fakeDoc = () => ({ createElement: (t: string) => new El(t) } as unknown as Document);
const makeEls = () => ({ grid: new El("section"), titleInput: new El("input"), urlInput: new El("input"),
  addButton: new El("button"), error: new El("p") } as unknown as HomeElements);
const tick = () => new Promise((r) => setTimeout(r, 0));
function store(): { data: Record<string, unknown>; a: HomeStorageAdapter } {
  const data: Record<string, unknown> = {};
  return { data, a: { supported: true,
    async get(k) { await tick(); return data[k]; },
    async set(k, v) { await tick(); data[k] = v; } } };
}

test("the manifest makes home.html the browser HOME page, not just the new tab", () => {
  assert.equal(manifest.chrome_url_overrides?.newtab, "home.html");
  assert.equal(manifest.chrome_settings_overrides?.homepage, "home.html",
    "chrome_settings_overrides.homepage must register home.html as the home page too");
});

test("the manifest description states the proxy/new-tab coupling honestly", () => {
  const d = String(manifest.description ?? "");
  assert.match(d, /home and new-tab/i);
  assert.match(d, /disabl|remov/i);
});

test("background.html hosts the single shortcut mutation owner", () => {
  const html = readFileSync(extDir + "/background.html", "utf8");
  assert.match(html, /id="shortcut-store-owner"/, "owner-activation marker present");
  const s = html.indexOf('src="dist/shortcutstore.js"'), b = html.indexOf('src="dist/background.js"');
  assert.ok(s > -1, "the background page loads the owner module");
  assert.ok(s < b, "the owner registers its onMessage listener before background.js's");
});

test("add() accepts a bare host WITH A PORT (retry once with https://)", async () => {
  const s = store();
  const ctl = new HomeController(fakeDoc(), makeEls(), s.a, { openUrl: () => {} }, () => "id1");
  await ctl.init();
  const ok = await ctl.add("Dev server", "localhost:8080");
  const urls = ((s.data["openbookHomeShortcuts"] as { shortcuts?: Shortcut[] })?.shortcuts ?? []).map((x) => x.url);
  console.log(`add('localhost:8080') -> ${JSON.stringify(ok)}; persisted=${JSON.stringify(urls)}`);
  assert.ok(ok, "'localhost:8080' must be accepted as a bare host:port");
  assert.deepEqual(urls, ["https://localhost:8080/"]);
});

test("add() accepts 'example.com:8443'", async () => {
  const s = store();
  const ctl = new HomeController(fakeDoc(), makeEls(), s.a, { openUrl: () => {} }, () => "id1");
  await ctl.init();
  const ok = await ctl.add("Admin", "example.com:8443");
  assert.ok(ok, "'example.com:8443' must be accepted as a bare host:port");
});

test("a REAL non-http(s) scheme is never salvaged by the https:// retry", async () => {
  const s = store();
  const ctl = new HomeController(fakeDoc(), makeEls(), s.a, { openUrl: () => {} }, () => "id1");
  await ctl.init();
  for (const bad of ["javascript:alert(1)", "file:///etc/passwd", "about:config", "data:text/html,x"]) {
    assert.ok(!(await ctl.add("Evil", bad)), `must reject ${bad}`);
  }
});
