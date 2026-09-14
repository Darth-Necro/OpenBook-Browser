// SPDX-License-Identifier: MPL-2.0
// OBT4-08: the local home/new-tab renderer + storage adapter. Exercises the REAL
// HomeController against a tiny DOM shim + a fake storage adapter:
//   * add / edit / reorder / delete persist through the adapter and re-render;
//   * an invalid (non-http(s)) URL is rejected via the shared sanitizer;
//   * opening the page performs NO network access (a global fetch is a failure);
//   * migration: a legacy bare-array doc and a tampered tile are handled safely;
//   * titles render as textContent only (no HTML injection).
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  HomeController, migrateHomeDoc, loadShortcuts, saveShortcuts, tileInitial,
  type HomeStorageAdapter, type HomeElements
} from "../home.js";
import type { Shortcut } from "../shortcuts.js";

// --- Minimal DOM shim -------------------------------------------------------
class El {
  children: El[] = [];
  attrs: Record<string, string> = {};
  className = "";
  private _text = "";
  hidden = false;
  value = "";
  listeners: Record<string, Array<(ev: unknown) => void>> = {};
  constructor(public tag: string) {}
  get firstChild(): El | null { return this.children[0] ?? null; }
  appendChild(c: El): void { this.children.push(c); }
  removeChild(c: El): void { this.children = this.children.filter((x) => x !== c); }
  setAttribute(k: string, v: string): void { this.attrs[k] = v; }
  getAttribute(k: string): string | null { return this.attrs[k] ?? null; }
  addEventListener(t: string, cb: (ev: unknown) => void): void { (this.listeners[t] ??= []).push(cb); }
  fire(t: string, ev: unknown = { preventDefault() {} }): void { for (const cb of this.listeners[t] ?? []) cb(ev); }
  set textContent(v: string) { this._text = v; }
  get textContent(): string { return this._text; }
}
function fakeDoc() {
  const created: El[] = [];
  const doc = {
    createElement: (tag: string) => { const e = new El(tag); created.push(e); return e; }
  } as unknown as Document;
  return { doc, created };
}
function makeEls() {
  const grid = new El("section");
  const titleInput = new El("input");
  const urlInput = new El("input");
  const addButton = new El("button");
  const error = new El("p");
  const els = {
    grid, titleInput, urlInput, addButton, error
  } as unknown as HomeElements;
  return { els, grid, titleInput, urlInput, addButton, error };
}

// --- Fake storage adapter ---------------------------------------------------
function fakeStore(seed?: unknown): HomeStorageAdapter & { data: Record<string, unknown>; setCount: number } {
  const data: Record<string, unknown> = {};
  if (seed !== undefined) data["openbookHomeShortcuts"] = seed;
  const store = {
    data, setCount: 0,
    async get(key: string) { return data[key]; },
    async set(key: string, value: unknown) { store.setCount++; data[key] = value; }
  };
  return store;
}

let idn = 0;
const idGen = () => `id${++idn}`;

test("migrateHomeDoc: absent/garbage => empty; legacy array wraps; tampered tile dropped", () => {
  // Docs are versioned AND revisioned (rev is the compare-and-set token, T5-05).
  assert.deepEqual(migrateHomeDoc(undefined), { version: 1, rev: 0, shortcuts: [] });
  assert.deepEqual(migrateHomeDoc({ nope: 1 }), { version: 1, rev: 0, shortcuts: [] });
  // Legacy bare array (pre-versioning) with one good + one dangerous tile.
  const legacy = [
    { id: "a", title: "Good", url: "https://good.test/" },
    { id: "b", title: "Evil", url: "javascript:alert(1)" }, // must be dropped
    { id: "c", title: "NoScheme", url: "file:///etc/passwd" } // must be dropped
  ];
  const doc = migrateHomeDoc(legacy);
  assert.equal(doc.version, 1);
  assert.equal(doc.shortcuts.length, 1, "only the http(s) tile survives migration");
  assert.equal(doc.shortcuts[0].url, "https://good.test/");
});

test("load/save round-trips a versioned document through the adapter", async () => {
  const store = fakeStore();
  const list: Shortcut[] = [{ id: "x", title: "X", url: "https://x.test/" }];
  await saveShortcuts(store, list);
  assert.deepEqual(store.data["openbookHomeShortcuts"], { version: 1, rev: 0, shortcuts: list });
  const loaded = await loadShortcuts(store);
  assert.deepEqual(loaded, list);
});

test("add persists + renders a tile; invalid URL is rejected (shared sanitizer)", async () => {
  const { doc } = fakeDoc();
  const { els, grid, error } = makeEls();
  const store = fakeStore();
  const ctl = new HomeController(doc, els, store, { openUrl: () => {} }, idGen);
  await ctl.init();

  const bad = await ctl.add("Evil", "javascript:alert(1)");
  assert.equal(bad, false, "a javascript: tile must be rejected");
  assert.equal((error as unknown as El).hidden, false, "an error is shown");
  assert.equal(ctl.getList().length, 0);
  assert.equal(store.setCount, 0, "a rejected add must not persist");

  const ok = await ctl.add("Example", "https://example.com");
  assert.equal(ok, true);
  assert.equal(ctl.getList().length, 1);
  assert.equal((grid as unknown as El).children.length, 1, "one tile rendered");
  assert.equal((store.data["openbookHomeShortcuts"] as { shortcuts: Shortcut[] }).shortcuts.length, 1,
    "the add is persisted");
});

test("bare host defaults to https and becomes a real tile", async () => {
  const { doc } = fakeDoc();
  const { els } = makeEls();
  const store = fakeStore();
  const ctl = new HomeController(doc, els, store, { openUrl: () => {} }, idGen);
  await ctl.init();
  assert.equal(await ctl.add("Bare", "example.org"), true);
  assert.equal(ctl.getList()[0].url, "https://example.org/");
});

test("edit / reorder / delete persist through the adapter", async () => {
  const { doc } = fakeDoc();
  const { els } = makeEls();
  const store = fakeStore();
  const ctl = new HomeController(doc, els, store, { openUrl: () => {} }, idGen);
  await ctl.init();
  await ctl.add("A", "https://a.test");
  await ctl.add("B", "https://b.test");
  await ctl.add("C", "https://c.test");
  const ids = ctl.getList().map((s) => s.id);

  await ctl.rename(ids[0], "Alpha");
  assert.equal(ctl.getList().find((s) => s.id === ids[0])!.title, "Alpha");

  await ctl.reorder(ids[2], 0);
  assert.deepEqual(ctl.getList().map((s) => s.title), ["C", "Alpha", "B"]);

  await ctl.remove(ids[1]);
  assert.deepEqual(ctl.getList().map((s) => s.title), ["C", "Alpha"]);

  // Every mutation persisted the latest list.
  const persisted = (store.data["openbookHomeShortcuts"] as { shortcuts: Shortcut[] }).shortcuts;
  assert.deepEqual(persisted.map((s) => s.title), ["C", "Alpha"]);
});

test("open() only launches sanitized http(s) URLs (defense-in-depth)", async () => {
  const { doc } = fakeDoc();
  const { els } = makeEls();
  const store = fakeStore();
  const opened: string[] = [];
  const ctl = new HomeController(doc, els, store, { openUrl: (u) => opened.push(u) }, idGen);
  await ctl.init();
  await ctl.add("A", "https://a.test");
  const id = ctl.getList()[0].id;
  ctl.open(id);
  assert.deepEqual(opened, ["https://a.test/"]);
  ctl.open("missing-id"); // no-op, no throw
  assert.deepEqual(opened, ["https://a.test/"]);
});

test("clicking a tile link opens via the sanitized path (textContent title, no HTML)", async () => {
  const { doc } = fakeDoc();
  const { els, grid } = makeEls();
  const store = fakeStore();
  const opened: string[] = [];
  const ctl = new HomeController(doc, els, store, { openUrl: (u) => opened.push(u) }, idGen);
  await ctl.init();
  await ctl.add("<img src=x onerror=alert(1)>", "https://safe.test");
  const gridEl = grid as unknown as El;
  const tile = gridEl.children[0];
  const link = tile.children.find((c) => c.className === "tile-link")!;
  // Title is stored as TEXT (textContent) — never parsed as markup.
  assert.equal(link.textContent, "<img src=x onerror=alert(1)>");
  assert.equal(link.tag, "a");
  link.fire("click");
  assert.deepEqual(opened, ["https://safe.test/"], "click navigates through the sanitized open path");
});

test("OPENING THE PAGE PERFORMS NO NETWORK ACCESS (fetch/XHR are forbidden)", async () => {
  // Trip-wire: any network primitive invoked during init/render fails the test.
  const g = globalThis as Record<string, unknown>;
  const savedFetch = g.fetch;
  const savedXHR = g.XMLHttpRequest;
  let hits = 0;
  g.fetch = () => { hits++; throw new Error("network access on home open (fetch)"); };
  g.XMLHttpRequest = function () { hits++; throw new Error("network access on home open (XHR)"); } as unknown;
  try {
    const { doc } = fakeDoc();
    const { els } = makeEls();
    const store = fakeStore({ version: 1, shortcuts: [
      { id: "a", title: "Cached", url: "https://a.test/" },
      { id: "b", title: "Site", url: "https://b.test/" }
    ] });
    const ctl = new HomeController(doc, els, store, { openUrl: () => {} }, idGen);
    await ctl.init(); // load + render both must be network-free
    ctl.render();
    // Local first-letter icons only — no favicon fetch.
    assert.equal(tileInitial(ctl.getList()[0]), "C");
    assert.equal(hits, 0, "no fetch/XHR may be called when the home page opens");
  } finally {
    g.fetch = savedFetch;
    g.XMLHttpRequest = savedXHR;
  }
});

test("home.html forbids remote origins (CSP) and loads home.js as a module", () => {
  const html = readFileSync(fileURLToPath(new URL("../home.html", import.meta.url)), "utf8");
  assert.match(html, /default-src 'none'/, "CSP must default-deny all origins");
  // No resource (src/href/@import/url()) may point at a remote origin. Placeholder
  // TEXT that mentions example.com is fine — it loads nothing.
  assert.ok(!/\b(src|href)\s*=\s*["']https?:\/\//i.test(html), "no remote src/href resource references");
  assert.ok(!/@import|url\(\s*["']?https?:\/\//i.test(html), "no remote CSS references");
  assert.match(html, /<script\s+type="module"\s+src="home\.js"><\/script>/,
    "home.html loads home.js as an ES module");
  assert.match(html, /href="home\.css"/, "styles are local");
});
