// SPDX-License-Identifier: MPL-2.0
// T5-04 / T5-05: the shipping local home / new-tab surface.
//
// Covers:
//   * new-tab override is registered in the packaged manifest, and the page +
//     its compiled JS are in the ship set (packaging closure inputs);
//   * add / open / rename / reorder / remove drive the real controller and
//     render VISIBLE, keyboard-focusable controls;
//   * a READ ERROR must NOT authorize overwriting the unknown saved record;
//   * a missing storage API surfaces an EXPLICIT error (no silent no-op);
//   * a two-window conflict does not lose an entry (conflict-aware CAS);
//   * a write failure keeps the form and returns not-success;
//   * opening the page performs NO network access (trip-wire).
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  HomeController, migrateHomeDoc, loadDoc, tileInitial,
  type HomeStorageAdapter, type HomeElements
} from "../src/home.js";
import type { Shortcut } from "../src/shortcuts.js";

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
  removeAttribute(k: string): void { delete this.attrs[k]; }
  addEventListener(t: string, cb: (ev: unknown) => void): void { (this.listeners[t] ??= []).push(cb); }
  fire(t: string, ev: unknown = { preventDefault() {} }): void { for (const cb of this.listeners[t] ?? []) cb(ev); }
  set textContent(v: string) { this._text = v; }
  get textContent(): string { return this._text; }
}
function fakeDoc() {
  return { createElement: (tag: string) => new El(tag) } as unknown as Document;
}
function makeEls() {
  const grid = new El("section");
  const titleInput = new El("input");
  const urlInput = new El("input");
  const addButton = new El("button");
  const error = new El("p");
  return {
    els: { grid, titleInput, urlInput, addButton, error } as unknown as HomeElements,
    grid, titleInput, urlInput, addButton, error
  };
}

// A conflict-aware fake shared store. Multiple adapters can be bound to the SAME
// backing object to model two windows over one profile.
function sharedBacking() { return { data: {} as Record<string, unknown>, setCount: 0 }; }
function adapterOver(
  b: { data: Record<string, unknown>; setCount: number },
  opts: { supported?: boolean; failNextSet?: boolean } = {}
): HomeStorageAdapter & { failNextSet: boolean } {
  const a = {
    supported: opts.supported,
    failNextSet: opts.failNextSet ?? false,
    async get(key: string) { return b.data[key]; },
    async set(key: string, value: unknown) {
      if (a.failNextSet) { a.failNextSet = false; throw new Error("write failed"); }
      b.setCount++; b.data[key] = value;
    }
  };
  return a;
}
// A store whose reads always throw (unreadable), but whose writes succeed — the
// exact shape of the T5-05a bug (read error then a blind overwrite).
function unreadableStore(b: { data: Record<string, unknown> }): HomeStorageAdapter {
  return {
    supported: true,
    async get() { throw new Error("storage unreadable"); },
    async set(key: string, value: unknown) { b.data[key] = value; }
  };
}

let idn = 0;
const idGen = () => `id${++idn}`;
// Drain the async commit chain (several awaited storage round-trips + the wire()
// .then) after a synchronous button click.
const flush = async (): Promise<void> => { for (let i = 0; i < 10; i++) await new Promise((r) => setTimeout(r, 0)); };

test("packaged manifest registers the new-tab override to home.html", () => {
  const man = JSON.parse(readFileSync(fileURLToPath(new URL("../manifest.json", import.meta.url)), "utf8"));
  assert.equal(man.chrome_url_overrides?.newtab, "home.html",
    "chrome_url_overrides.newtab must point at home.html");
});

test("home page + compiled JS are in the XPI ship set (closure inputs)", () => {
  const dir = fileURLToPath(new URL("..", import.meta.url));
  const html = readFileSync(dir + "/home.html", "utf8");
  // The page loads the COMPILED module and local CSS only.
  assert.match(html, /<script\s+type="module"\s+src="dist\/home\.js"><\/script>/,
    "home.html loads dist/home.js as an ES module");
  assert.match(html, /href="home\.css"/, "local stylesheet");
  assert.match(html, /default-src 'none'/, "CSP default-denies all origins");
  assert.ok(!/\b(src|href)\s*=\s*["']https?:\/\//i.test(html), "no remote resource references");
  // The compiled-output closure is only checkable once `npm run build` has run
  // (dist/ is gitignored and absent in a git-less tester copy, and node:tests run
  // BEFORE the build in the gate). When dist/home.js exists, assert the relative
  // import closure; otherwise this is covered by test_component_assembly (which
  // builds/seeds dist). The source contract above (newtab override + home.html ->
  // dist/home.js + local-only CSP) is verified deps-free either way.
  if (existsSync(dir + "/dist/home.js")) {
    const homeJs = readFileSync(dir + "/dist/home.js", "utf8");
    readFileSync(dir + "/dist/shortcuts.js", "utf8"); // throws if missing
    assert.match(homeJs, /from\s+["']\.\/shortcuts\.js["']/,
      "dist/home.js imports the shipped ./shortcuts.js (relative closure)");
  }
});

test("add / open / rename / reorder / remove drive the controller + render controls", async () => {
  const b = sharedBacking();
  const store = adapterOver(b);
  const els = makeEls();
  const opened: string[] = [];
  const ctl = new HomeController(
    fakeDoc(), els.els, store,
    { openUrl: (u) => opened.push(u), promptTitle: () => "Renamed" },
    idGen
  );
  await ctl.init();

  assert.equal(await ctl.add("A", "https://a.test"), true);
  assert.equal(await ctl.add("B", "https://b.test"), true);
  assert.equal(await ctl.add("C", "https://c.test"), true);
  const ids = ctl.getList().map((s) => s.id);

  // Rendered tiles expose visible, keyboard-focusable <button> controls.
  const gridEl = els.grid as unknown as El;
  const tile0 = gridEl.children[0];
  const controls = tile0.children.find((c) => c.className === "tile-controls")!;
  const btnClasses = controls.children.map((c) => c.className).sort();
  assert.deepEqual(btnClasses, ["tile-delete", "tile-down", "tile-rename", "tile-up"],
    "each tile renders reorder/rename/remove buttons");
  assert.ok(controls.children.every((c) => c.tag === "button"),
    "controls are real buttons (native keyboard activation)");
  // First tile's 'move left' is disabled at the boundary.
  assert.equal(tile0.children.find((c) => c.className === "tile-controls")!
    .children.find((c) => c.className === "tile-up")!.getAttribute("disabled"), "");

  // open: click the link -> sanitized open path.
  const link0 = tile0.children.find((c) => c.className === "tile-link")!;
  link0.fire("click");
  assert.deepEqual(opened, ["https://a.test/"]);

  // rename via the visible rename button (uses promptTitle callback).
  const renBtn = tile0.children.find((c) => c.className === "tile-controls")!
    .children.find((c) => c.className === "tile-rename")!;
  renBtn.fire("click");
  await flush();
  assert.equal(ctl.getList().find((s) => s.id === ids[0])!.title, "Renamed");

  // reorder: move C to the front.
  assert.equal(await ctl.reorder(ids[2], 0), true);
  assert.deepEqual(ctl.getList().map((s) => s.title), ["C", "Renamed", "B"]);

  // remove B.
  assert.equal(await ctl.remove(ids[1]), true);
  assert.deepEqual(ctl.getList().map((s) => s.title), ["C", "Renamed"]);

  // Persisted state matches.
  const persisted = (b.data["openbookHomeShortcuts"] as { shortcuts: Shortcut[] }).shortcuts;
  assert.deepEqual(persisted.map((s) => s.title), ["C", "Renamed"]);
});

test("READ ERROR must NOT authorize overwriting the unknown saved record (T5-05a)", async () => {
  // The profile ALREADY has real saved shortcuts on disk.
  const b = { data: { openbookHomeShortcuts: { version: 1, rev: 3, shortcuts: [
    { id: "keep", title: "Real Saved Site", url: "https://saved.test/" }
  ] } } };
  const store = unreadableStore(b); // reads throw, writes would succeed
  const els = makeEls();
  const ctl = new HomeController(fakeDoc(), els.els, store, { openUrl: () => {} }, idGen);
  await ctl.init();

  assert.equal(ctl.canMutate(), false, "an unreadable store disables mutations");
  assert.notEqual((els.error as unknown as El).textContent, "", "an explicit error is shown");

  // An add() must be REFUSED — it must not blindly overwrite the saved record.
  const ok = await ctl.add("Injected", "https://evil-overwrite.test");
  assert.equal(ok, false, "add must fail when saved data is unknown");
  // The real saved record on disk is untouched.
  const onDisk = b.data["openbookHomeShortcuts"] as { shortcuts: Shortcut[] };
  assert.equal(onDisk.shortcuts.length, 1);
  assert.equal(onDisk.shortcuts[0].url, "https://saved.test/", "saved data was NOT overwritten");
});

test("missing storage API surfaces an EXPLICIT error (no silent no-op) (T5-05c)", async () => {
  const b = sharedBacking();
  const store = adapterOver(b, { supported: false });
  const els = makeEls();
  const ctl = new HomeController(fakeDoc(), els.els, store, { openUrl: () => {} }, idGen);
  await ctl.init();

  assert.equal(ctl.canMutate(), false);
  assert.match((els.error as unknown as El).textContent, /unavailable/i,
    "an unsupported storage API is reported explicitly");

  const ok = await ctl.add("X", "https://x.test");
  assert.equal(ok, false, "a write against an unsupported API must not report success");
  assert.equal(b.setCount, 0, "and must not silently no-op as if it saved");
});

test("two-window conflict does not lose an entry (conflict-aware CAS) (T5-05b)", async () => {
  // Two controllers over the SAME backing store, both started from empty.
  const b = sharedBacking();
  const winA = new HomeController(fakeDoc(), makeEls().els, adapterOver(b), { openUrl: () => {} }, () => `A-${++idn}`);
  const winB = new HomeController(fakeDoc(), makeEls().els, adapterOver(b), { openUrl: () => {} }, () => `B-${++idn}`);
  await winA.init();
  await winB.init();

  // Window A adds one, then Window B adds a different one. B re-reads A's write
  // (compare-and-set base), so both survive instead of B clobbering A.
  assert.equal(await winA.add("From A", "https://a.win/"), true);
  assert.equal(await winB.add("From B", "https://b.win/"), true);

  const persisted = (b.data["openbookHomeShortcuts"] as { shortcuts: Shortcut[] }).shortcuts;
  const urls = persisted.map((s) => s.url).sort();
  assert.deepEqual(urls, ["https://a.win/", "https://b.win/"],
    "neither window's entry is lost");
});

test("write FAILURE keeps the form and returns not-success (T5-05d)", async () => {
  const b = sharedBacking();
  const store = adapterOver(b, { failNextSet: true });
  const els = makeEls();
  const ctl = new HomeController(fakeDoc(), els.els, store, { openUrl: () => {} }, idGen);
  await ctl.init();

  // Populate the form as the DOM wiring would, then submit through wire().
  (els.titleInput as unknown as El).value = "Kept Title";
  (els.urlInput as unknown as El).value = "https://kept.test";
  ctl.wire();
  (els.addButton as unknown as El).fire("click");
  await flush();

  // The write failed: form contents are RETAINED (not cleared) and nothing added.
  assert.equal((els.titleInput as unknown as El).value, "Kept Title", "title retained on failure");
  assert.equal((els.urlInput as unknown as El).value, "https://kept.test", "url retained on failure");
  assert.equal(ctl.getList().length, 0, "no entry added on write failure");
  assert.notEqual((els.error as unknown as El).textContent, "", "an error is surfaced");

  // A direct add() also returns false on write failure (idempotent contract).
  store.failNextSet = true;
  assert.equal(await ctl.add("Z", "https://z.test"), false);
});

test("successful add clears the form ONLY after the write persists (T5-05d)", async () => {
  const b = sharedBacking();
  const store = adapterOver(b);
  const els = makeEls();
  const ctl = new HomeController(fakeDoc(), els.els, store, { openUrl: () => {} }, idGen);
  await ctl.init();
  (els.titleInput as unknown as El).value = "Good";
  (els.urlInput as unknown as El).value = "https://good.test";
  ctl.wire();
  (els.addButton as unknown as El).fire("click");
  await flush();
  assert.equal((els.titleInput as unknown as El).value, "", "form cleared after a successful persist");
  assert.equal(ctl.getList().length, 1);
});

test("loadDoc distinguishes ok / unreadable / unsupported", async () => {
  const okB = { data: {} as Record<string, unknown> };
  assert.equal((await loadDoc(adapterOver(okB))).status, "ok", "absent value => ok/fresh");
  assert.equal((await loadDoc(unreadableStore({ data: {} }))).status, "unreadable");
  assert.equal((await loadDoc(adapterOver(sharedBacking(), { supported: false }))).status, "unsupported");
});

test("OPENING THE PAGE PERFORMS NO NETWORK ACCESS (fetch/XHR forbidden)", async () => {
  const g = globalThis as Record<string, unknown>;
  const savedFetch = g.fetch;
  const savedXHR = g.XMLHttpRequest;
  let hits = 0;
  g.fetch = () => { hits++; throw new Error("network access on home open (fetch)"); };
  g.XMLHttpRequest = function () { hits++; throw new Error("network access on home open (XHR)"); } as unknown;
  try {
    const b = { data: { openbookHomeShortcuts: { version: 1, rev: 1, shortcuts: [
      { id: "a", title: "Cached", url: "https://a.test/" }
    ] } } };
    const els = makeEls();
    const ctl = new HomeController(fakeDoc(), els.els, adapterOver(b), { openUrl: () => {} }, idGen);
    await ctl.init();
    ctl.render();
    assert.equal(tileInitial(ctl.getList()[0]), "C", "local first-letter icon, no favicon fetch");
    assert.equal(hits, 0, "no fetch/XHR when the home page opens");
  } finally {
    g.fetch = savedFetch;
    g.XMLHttpRequest = savedXHR;
  }
});

test("migrateHomeDoc drops non-http(s) tiles and preserves rev", () => {
  const doc = migrateHomeDoc({ version: 1, rev: 7, shortcuts: [
    { id: "a", title: "Good", url: "https://good.test/" },
    { id: "b", title: "Evil", url: "javascript:alert(1)" }
  ] });
  assert.equal(doc.rev, 7);
  assert.equal(doc.shortcuts.length, 1);
  assert.equal(doc.shortcuts[0].url, "https://good.test/");
});
