// SPDX-License-Identifier: MPL-2.0
// OB6-06 / T5-04 / T5-05: the shipping local home + new-tab surface.
//
// EVERYTHING here drives the REAL production entry points:
//   * HomeController (src/home.ts -> dist/home.js, loaded by home.html), and
//   * the REAL ShortcutStore owner (src/shortcutstore.ts -> dist/shortcutstore.js,
//     registered by background.html) reached through a MOCKED browser.runtime
//     that reproduces Firefox's onMessage dispatch: every listener is called and
//     the sender's promise is resolved with Promise.race over the ones that
//     answered (toolkit/components/extensions/ExtensionChild.sys.mjs,
//     MessageEvent.emit). background.js's real listener — which answers EVERY
//     message from this extension immediately, with {ok:false,...} — is included
//     in that race, because in the shipped background page it is really there.
// No helper wrapper is tested in place of the shipping code.
//
// Coverage:
//   * OB6-06 concurrency matrix: add/add, add/remove, rename/reorder, revision
//     drift, post-write-read failure, storage rejection, background-page
//     restart + op-id replay (idempotent), and explicit UNKNOWN-COMMIT;
//   * the manifest registers home.html as BOTH the new-tab override and the
//     browser homepage override, and states the proxy coupling;
//   * a bare host:port the sanitizer rejects is retried once with https://,
//     while a real non-http(s) scheme is NEVER retried;
//   * a read error must not authorize overwriting the unknown saved record;
//   * a missing storage API is an explicit failure (no silent no-op);
//   * opening the page performs NO network access (trip-wire);
//   * the page + its compiled module closure are packaging inputs.
//
// This is the ONLY home suite: src/__tests__/home.test.ts was an identical
// (strict-subset) persistence copy with its own duplicate DOM shim, and
// frontend/home/nodetests/home.nodetest.ts was a third copy over re-export
// shims. Both are gone; this file carries their assertions.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  HomeController, normalizeTypedUrl, tileInitial,
  type HomeElements, type HomeMutationTransport
} from "../src/home.js";
import {
  migrateHomeDoc, loadDoc, registerShortcutStore, SHORTCUT_STORAGE_KEY,
  type HomeStorageAdapter, type OwnerRuntime
} from "../src/shortcutstore.js";
import type { Shortcut } from "../src/shortcuts.js";

// --- Minimal DOM shim (the ONE copy in the tree) ----------------------------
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
const fakeDoc = (): Document => ({ createElement: (t: string) => new El(t) } as unknown as Document);
function makeEls() {
  const grid = new El("section"), titleInput = new El("input"), urlInput = new El("input");
  const addButton = new El("button"), error = new El("p");
  return {
    els: { grid, titleInput, urlInput, addButton, error } as unknown as HomeElements,
    grid, titleInput, urlInput, addButton, error
  };
}

// --- A REAL asynchronous profile store --------------------------------------
// Every get/set yields to the event loop, exactly like browser.storage.local's
// IPC round-trip. That is what makes two in-flight commits genuinely interleave
// (the shape tester6 reproduced), rather than resolving synchronously.
const tick = (): Promise<void> => new Promise((r) => setTimeout(r, 0));

interface Backing {
  data: Record<string, unknown>;
  sets: number;
  /** Reads throw from now on. */
  failGets: boolean;
  /** Writes throw from now on. */
  failSets: boolean;
  /** Arm "the write lands, then every read fails": the exact post-write-read
   * failure OB6-06 requires to be reported as UNKNOWN-COMMIT. */
  failGetsAfterNextSet: boolean;
}
function backing(seed?: Record<string, unknown>): Backing {
  return { data: { ...(seed ?? {}) }, sets: 0, failGets: false, failSets: false, failGetsAfterNextSet: false };
}
/** One profile's storage as seen by one page/owner. Several adapters may share
 * a Backing to model several windows over ONE profile. */
function adapterOver(b: Backing, opts: { supported?: boolean } = {}): HomeStorageAdapter {
  return {
    supported: opts.supported,
    async get(key: string): Promise<unknown> {
      await tick();
      if (b.failGets) throw new Error("storage unreadable");
      return b.data[key];
    },
    async set(key: string, value: unknown): Promise<void> {
      await tick();
      if (b.failSets) throw new Error("write failed");
      b.sets++;
      b.data[key] = value;
      if (b.failGetsAfterNextSet) { b.failGetsAfterNextSet = false; b.failGets = true; }
    }
  };
}
const persisted = (b: Backing): Shortcut[] =>
  ((b.data[SHORTCUT_STORAGE_KEY] as { shortcuts?: Shortcut[] } | undefined)?.shortcuts ?? []);
const persistedUrls = (b: Backing): string[] => persisted(b).map((s) => s.url).sort();

// --- A mocked browser.runtime with Firefox's dispatch semantics --------------
interface MockRuntime {
  runtime: OwnerRuntime;
  /** Number of listeners that ANSWERED the last sendMessage. */
  answered: number;
  sendMessage(msg: unknown): Promise<unknown>;
}
function mockRuntime(id = "proxy-manager@openbook.browser"): MockRuntime {
  const listeners: Array<(m: unknown, s?: { id?: string }) => unknown> = [];
  const mr: MockRuntime = {
    runtime: { id, onMessage: { addListener(cb): void { listeners.push(cb); } } },
    answered: 0,
    async sendMessage(msg: unknown): Promise<unknown> {
      const answers: Array<Promise<unknown>> = [];
      for (const l of listeners) {
        const r = l(msg, { id });
        if (r === undefined) continue; // this listener declined to handle it
        answers.push(Promise.resolve(r));
      }
      mr.answered = answers.length;
      if (answers.length === 0) return undefined;
      return Promise.race(answers); // Firefox: first listener to answer wins
    }
  };
  return mr;
}
/** background.js's REAL listener shape: it answers EVERY message from this
 * extension, synchronously (no I/O), so it usually wins the race. */
function addBackgroundJsListener(mr: MockRuntime): void {
  (mr.runtime.onMessage as { addListener(cb: (m: unknown, s?: { id?: string }) => unknown): void })
    .addListener((_m, s) => {
      if (s && s.id !== mr.runtime.id) return Promise.resolve({ ok: false, error: "forbidden" });
      return Promise.resolve({ ok: false, error: "invalid-request" });
    });
}
const transportFor = (mr: MockRuntime): HomeMutationTransport =>
  ({ supported: true, send: (req) => mr.sendMessage(req) });

let idn = 0;
const opIds = (prefix: string) => (): string => `${prefix}-${++idn}`;
/** Drain the async commit chain after a synchronous button click. */
const flush = async (): Promise<void> => { for (let i = 0; i < 40; i++) await tick(); };

/** Build one profile: N home pages talking to ONE background owner. */
function profile(b: Backing, windows: string[], opts: { withBackgroundJs?: boolean } = {}) {
  const mr = mockRuntime();
  // Registration order mirrors background.html: the owner first, background.js
  // second. Correctness must NOT depend on that order, which the
  // "background.js wins the race" test below proves.
  registerShortcutStore(mr.runtime, adapterOver(b), opIds("sc"));
  if (opts.withBackgroundJs) addBackgroundJsListener(mr);
  const pages = windows.map((w) => {
    const els = makeEls();
    const ctl = new HomeController(
      fakeDoc(), els.els, adapterOver(b),
      { openUrl: () => {}, promptTitle: () => "Renamed" },
      transportFor(mr), opIds(w)
    );
    return { ctl, ...els };
  });
  return { mr, pages };
}

// ============================================================================
// OB6-06 — the serialized mutation owner
// ============================================================================

test("OB6-06 add/add: two concurrent adds over one profile BOTH persist", async () => {
  const b = backing();
  const { pages } = profile(b, ["A", "B"]);
  const [a, bb] = pages;
  await a.ctl.init();
  await bb.ctl.init();

  const [ra, rb] = await Promise.all([
    a.ctl.add("From A", "https://a.win/"),
    bb.ctl.add("From B", "https://b.win/")
  ]);

  // The FORBIDDEN outcome of OB6-06: two "applied" answers with one record gone.
  if (ra.status === "applied" && rb.status === "applied") {
    assert.deepEqual(persistedUrls(b), ["https://a.win/", "https://b.win/"],
      "two success responses with a missing persisted record are FORBIDDEN");
  } else {
    assert.ok(ra.status === "applied" || rb.status === "applied", "at least one add succeeds");
    for (const [r, url] of [[ra, "https://a.win/"], [rb, "https://b.win/"]] as const) {
      if (r.status === "applied") assert.ok(persistedUrls(b).includes(url), "an acknowledged add IS persisted");
      else assert.ok(r.status === "rejected" || r.status === "unknown-commit", "otherwise an EXPLICIT failure");
    }
  }
  // The serialized owner applies both, so the strong outcome is the real one.
  assert.deepEqual(persistedUrls(b), ["https://a.win/", "https://b.win/"]);
  assert.equal((b.data[SHORTCUT_STORAGE_KEY] as { rev: number }).rev, 2, "each commit advances rev exactly once");
});

test("OB6-06 add/remove: a concurrent add and remove both apply, in some serial order", async () => {
  const b = backing();
  const { pages } = profile(b, ["A", "B"]);
  const [a, bb] = pages;
  await a.ctl.init();
  const seed = await a.ctl.add("Seed", "https://seed.test/");
  assert.equal(seed.status, "applied");
  await bb.ctl.init();
  const seedId = bb.ctl.getList()[0].id;

  const [radd, rrem] = await Promise.all([
    a.ctl.add("Fresh", "https://fresh.test/"),
    bb.ctl.remove(seedId)
  ]);
  assert.equal(radd.status, "applied");
  assert.equal(rrem.status, "applied");
  assert.deepEqual(persistedUrls(b), ["https://fresh.test/"],
    "the add survives the concurrent remove and the remove is not undone by it");
});

test("OB6-06 rename/reorder: concurrent edits both land on a fresh base", async () => {
  const b = backing();
  const { pages } = profile(b, ["A", "B"]);
  const [a, bb] = pages;
  await a.ctl.init();
  for (const [t, u] of [["One", "https://1.test/"], ["Two", "https://2.test/"], ["Three", "https://3.test/"]]) {
    assert.equal((await a.ctl.add(t, u)).status, "applied");
  }
  await bb.ctl.init();
  const ids = a.ctl.getList().map((s) => s.id);

  const [rr, ro] = await Promise.all([
    a.ctl.rename(ids[0], "Renamed"),
    bb.ctl.reorder(ids[2], 0)
  ]);
  assert.equal(rr.status, "applied");
  assert.equal(ro.status, "applied");
  const doc = persisted(b);
  assert.equal(doc.find((s) => s.id === ids[0])!.title, "Renamed", "the rename is not lost");
  assert.equal(doc[0].id, ids[2], "the reorder is not lost");
  assert.equal(doc.length, 3);
});

test("OB6-06 revision drift: a stale page's edit applies to the CURRENT document", async () => {
  const b = backing();
  const { pages } = profile(b, ["A", "B"]);
  const [a, bb] = pages;
  await a.ctl.init();
  await bb.ctl.init();
  assert.equal((await bb.ctl.add("B only", "https://b-only.test/")).status, "applied");

  // Page A never saw B's write: its in-memory list is still empty (rev drift).
  assert.deepEqual(a.ctl.getList().map((s) => s.url), [], "page A is genuinely stale");
  assert.equal((await a.ctl.add("A later", "https://a-later.test/")).status, "applied");

  assert.deepEqual(persistedUrls(b), ["https://a-later.test/", "https://b-only.test/"],
    "a stale writer must not roll the document back to its own base");
  assert.deepEqual(a.ctl.getList().map((s) => s.url).sort(),
    ["https://a-later.test/", "https://b-only.test/"], "and the stale page adopts the owner's truth");
});

test("OB6-06 rename of a record another window deleted is REJECTED not-found", async () => {
  const b = backing();
  const { pages } = profile(b, ["A", "B"]);
  const [a, bb] = pages;
  await a.ctl.init();
  assert.equal((await a.ctl.add("Doomed", "https://doomed.test/")).status, "applied");
  await bb.ctl.init();
  const id = a.ctl.getList()[0].id;
  assert.equal((await bb.ctl.remove(id)).status, "applied");

  const r = await a.ctl.rename(id, "Too late");
  assert.deepEqual(r, { status: "rejected", error: "not-found" });
  assert.notEqual(a.error.textContent, "", "the refusal is surfaced to the user");
});

test("OB6-06 post-write-read failure => explicit UNKNOWN-COMMIT (never 'saved')", async () => {
  const b = backing();
  const { pages } = profile(b, ["A"]);
  const [a] = pages;
  await a.ctl.init();

  // The write LANDS; the owner's CONFIRMING read then fails, so whether it
  // persisted is genuinely unknowable from inside the extension.
  b.failGetsAfterNextSet = true;
  const r = await a.ctl.add("Ghost", "https://ghost.test/");
  assert.equal(r.status, "unknown-commit", "an unconfirmable write is UNKNOWN, not success and not failure");
  assert.match(a.error.textContent, /may or may not have been saved/i);
  // Honest: the record really DID persist here — which is exactly why claiming
  // failure would be as wrong as claiming success.
  assert.deepEqual(persistedUrls(b), ["https://ghost.test/"]);
});

test("OB6-06 storage rejection => REJECTED write-failed, nothing persisted, form retained", async () => {
  const b = backing();
  const { pages } = profile(b, ["A"]);
  const [a] = pages;
  await a.ctl.init();
  b.failSets = true;

  a.titleInput.value = "Kept Title";
  a.urlInput.value = "https://kept.test";
  a.ctl.wire();
  a.addButton.fire("click");
  await flush();

  assert.equal(a.titleInput.value, "Kept Title", "title retained when the write failed");
  assert.equal(a.urlInput.value, "https://kept.test", "url retained when the write failed");
  assert.equal(b.sets, 0, "nothing was written");
  assert.deepEqual(persistedUrls(b), []);
  assert.notEqual(a.error.textContent, "", "an explicit error is surfaced");

  const direct = await a.ctl.add("Z", "https://z.test");
  assert.deepEqual(direct, { status: "rejected", error: "write-failed" });
});

test("OB6-06 background-page restart: replaying an op id is IDEMPOTENT", async () => {
  const b = backing();
  const mr1 = mockRuntime();
  registerShortcutStore(mr1.runtime, adapterOver(b), opIds("sc"));
  const req = { type: "openbook.shortcuts.mutate", opId: "stable-op-1",
    op: { kind: "add", title: "Once", url: "https://once.test/" } };

  const first = await mr1.sendMessage(req) as { status: string; rev: number };
  assert.equal(first.status, "applied");
  assert.equal(first.rev, 1);
  assert.deepEqual(persistedUrls(b), ["https://once.test/"]);

  // The background page restarts/crashes: a BRAND NEW owner over the same
  // profile. The caller retries the SAME op id (it never saw the answer).
  const mr2 = mockRuntime();
  registerShortcutStore(mr2.runtime, adapterOver(b), opIds("sc2"));
  const replay = await mr2.sendMessage(req) as { status: string; rev: number };
  assert.equal(replay.status, "applied", "a replayed op id reports the committed state");
  assert.equal(replay.rev, 1, "and does NOT advance the revision");
  assert.deepEqual(persistedUrls(b), ["https://once.test/"], "the op is NOT applied twice");
  assert.equal(b.sets, 1, "the replay performs no second write");
});

test("OB6-06 UNKNOWN-COMMIT when no owner ever answers and nothing lands", async () => {
  const b = backing();
  const mr = mockRuntime();
  addBackgroundJsListener(mr); // only background.js is listening: no owner at all
  const els = makeEls();
  const ctl = new HomeController(fakeDoc(), els.els, adapterOver(b), { openUrl: () => {} },
    transportFor(mr), opIds("X"));
  await ctl.init();

  const r = await ctl.add("Lost", "https://lost.test/");
  assert.equal(r.status, "unknown-commit");
  assert.deepEqual(persistedUrls(b), [], "nothing was written");
  assert.match(els.error.textContent, /may or may not have been saved/i,
    "the user is told the truth, not 'saved'");
});

test("OB6-06 background.js WINS the runtime.onMessage race; the journal still decides", async () => {
  const b = backing();
  const mr = mockRuntime();
  // background.js FIRST: it answers instantly, so it always wins Promise.race
  // and the owner's reply never reaches the page.
  addBackgroundJsListener(mr);
  registerShortcutStore(mr.runtime, adapterOver(b), opIds("sc"));
  const els = makeEls();
  const ctl = new HomeController(fakeDoc(), els.els, adapterOver(b), { openUrl: () => {} },
    transportFor(mr), opIds("W"));
  await ctl.init();

  const r = await ctl.add("Raced", "https://raced.test/");
  assert.equal(mr.answered, 2, "both listeners answered — the race is real");
  assert.equal(r.status, "applied", "the persisted op journal establishes the outcome");
  assert.deepEqual(persistedUrls(b), ["https://raced.test/"]);
  assert.equal(b.sets, 1, "the same op id is retried, never applied twice");
  assert.equal(els.error.textContent, "");
});

test("the owner stays SILENT for messages that are not shortcut ops", async () => {
  const b = backing();
  const mr = mockRuntime();
  registerShortcutStore(mr.runtime, adapterOver(b), opIds("sc"));
  addBackgroundJsListener(mr);
  const reply = await mr.sendMessage({ cmd: "getState" });
  assert.equal(mr.answered, 1, "only background.js answers a popup message");
  assert.deepEqual(reply, { ok: false, error: "invalid-request" },
    "the owner must never steal background.js's reply to the popup");
});

test("a malformed mutation is REJECTED bad-request, not silently applied", async () => {
  const b = backing();
  const mr = mockRuntime();
  registerShortcutStore(mr.runtime, adapterOver(b), opIds("sc"));
  const r = await mr.sendMessage({ type: "openbook.shortcuts.mutate", opId: "", op: { kind: "nope" } });
  assert.deepEqual(r, { type: "openbook.shortcuts.result", opId: "", status: "rejected", error: "bad-request" });
  assert.equal(b.sets, 0);
});

// ============================================================================
// Typed-address normalization (bare host, host:port)
// ============================================================================

test("a bare host or host:port is retried once with https://; a real scheme never is", () => {
  assert.equal(normalizeTypedUrl("https://example.com/"), "https://example.com/");
  assert.equal(normalizeTypedUrl("example.com"), "https://example.com/");
  assert.equal(normalizeTypedUrl("example.com/path?q=1"), "https://example.com/path?q=1");
  // OB6-06 follow-up: the URL parser reads "localhost:8080" as scheme
  // "localhost", so a bare host WITH A PORT used to be rejected outright.
  assert.equal(normalizeTypedUrl("localhost:8080"), "https://localhost:8080/");
  assert.equal(normalizeTypedUrl("example.com:8443"), "https://example.com:8443/");
  assert.equal(normalizeTypedUrl("127.0.0.1:3000"), "https://127.0.0.1:3000/");
  // A REAL non-http(s) scheme must NOT be salvaged: prepending https:// to
  // "file:///etc/passwd" would turn a rejected address into an accepted one.
  for (const bad of ["javascript:alert(1)", "data:text/html,<script>1</script>",
    "file:///etc/passwd", "about:config", "chrome://settings", "ftp://h/f",
    "mailto:a@b.test", "blob:https://x/y", "", "   ", "not a url"]) {
    assert.equal(normalizeTypedUrl(bad), null, `must not salvage ${JSON.stringify(bad)}`);
  }
});

test("typing 'localhost:8080' / 'example.com:8443' adds a real tile end-to-end", async () => {
  const b = backing();
  const { pages } = profile(b, ["A"]);
  const [a] = pages;
  await a.ctl.init();
  assert.equal((await a.ctl.add("Dev server", "localhost:8080")).status, "applied");
  assert.equal((await a.ctl.add("Admin", "example.com:8443")).status, "applied");
  assert.deepEqual(persistedUrls(b), ["https://example.com:8443/", "https://localhost:8080/"]);

  const evil = await a.ctl.add("Evil", "javascript:alert(1)");
  assert.deepEqual(evil, { status: "rejected", error: "invalid-url" });
  assert.equal(persistedUrls(b).length, 2, "the dangerous address was never stored");
});

// ============================================================================
// Manifest / page wiring
// ============================================================================

const extDir = fileURLToPath(new URL("..", import.meta.url));
const manifest = JSON.parse(readFileSync(extDir + "/manifest.json", "utf8"));

test("the manifest registers home.html as BOTH the new tab and the browser homepage", () => {
  assert.equal(manifest.chrome_url_overrides?.newtab, "home.html",
    "chrome_url_overrides.newtab must point at home.html");
  assert.equal(manifest.chrome_settings_overrides?.homepage, "home.html",
    "chrome_settings_overrides.homepage makes it the HOME page too (Firefox applies it " +
    "through ExtensionPreferencesManager as homepage_override: it is an overridable " +
    "request with a user-facing doorhanger, not a lock)");
  assert.ok(existsSync(extDir + "/home.html"), "the page both keys name actually ships");
  // A homepage override needs a stable add-on id.
  assert.equal(manifest.browser_specific_settings?.gecko?.id, "proxy-manager@openbook.browser");
});

test("the proxy button is placed on the toolbar, not left in the Extensions panel", () => {
  // The popup behind this button is where a person reads whether browsing is blocked
  // or ready ("Blocked until you choose", "Direct (no proxy)", "Protected (SOCKS ...)").
  // Without default_area Firefox 162 puts a new browser_action in the Extensions panel
  // (browser.uiCustomization.state: "unified-extensions-area"), where a first-time user
  // does not see it. Observed on the installed candidate with a fresh profile.
  assert.equal(manifest.browser_action?.default_area, "navbar", "browser_action.default_area must be navbar");
  assert.equal(manifest.browser_action?.default_popup, "popup.html", "the button still opens the status popup");
});

test("the manifest description states the proxy/new-tab coupling honestly", () => {
  const d = String(manifest.description ?? "");
  assert.match(d, /home and new-tab/i, "about:addons must say this add-on provides the home/new-tab page");
  assert.match(d, /disabl|remov/i, "and that disabling/removing it removes that page too");
});

test("background.html hosts the owner exactly once, before background.js", () => {
  const html = readFileSync(extDir + "/background.html", "utf8");
  assert.match(html, /id="shortcut-store-owner"/,
    "the owner-activation marker element is present in the background page ONLY");
  const store = html.indexOf('src="dist/shortcutstore.js"');
  const bg = html.indexOf('src="dist/background.js"');
  assert.ok(store > -1 && bg > -1, "both background modules are loaded");
  assert.ok(store < bg, "the owner registers its onMessage listener first");
  assert.equal(readFileSync(extDir + "/home.html", "utf8").includes("shortcut-store-owner"), false,
    "the home page must NOT activate a second owner");
});

test("home page + compiled module closure are XPI ship-set inputs", () => {
  const html = readFileSync(extDir + "/home.html", "utf8");
  assert.match(html, /<script\s+type="module"\s+src="dist\/home\.js"><\/script>/,
    "home.html loads dist/home.js as an ES module");
  assert.match(html, /href="home\.css"/, "local stylesheet");
  assert.match(html, /default-src 'none'/, "CSP default-denies all origins");
  assert.ok(!/\b(src|href)\s*=\s*["']https?:\/\//i.test(html), "no remote resource references");
  // dist/ is gitignored and absent before `npm run build` (and in a git-less
  // tester copy), so the compiled closure is asserted only when it exists;
  // tests/install-upgrade/test_component_assembly.py enforces it for real.
  if (existsSync(extDir + "/dist/home.js")) {
    const homeJs = readFileSync(extDir + "/dist/home.js", "utf8");
    readFileSync(extDir + "/dist/shortcuts.js", "utf8");     // throws if missing
    readFileSync(extDir + "/dist/shortcutstore.js", "utf8"); // throws if missing
    assert.match(homeJs, /from\s+["']\.\/shortcuts\.js["']/, "relative closure: ./shortcuts.js");
    assert.match(homeJs, /from\s+["']\.\/shortcutstore\.js["']/, "relative closure: ./shortcutstore.js");
  }
});

// ============================================================================
// Rendering, privacy, and the read/write guards
// ============================================================================

test("add / open / rename / reorder / remove render visible keyboard-focusable controls", async () => {
  const b = backing();
  const mr = mockRuntime();
  registerShortcutStore(mr.runtime, adapterOver(b), opIds("sc"));
  const els = makeEls();
  const opened: string[] = [];
  const ctl = new HomeController(fakeDoc(), els.els, adapterOver(b),
    { openUrl: (u) => opened.push(u), promptTitle: () => "Renamed" },
    transportFor(mr), opIds("R"));
  await ctl.init();
  for (const [t, u] of [["A", "https://a.test"], ["B", "https://b.test"], ["C", "https://c.test"]]) {
    assert.equal((await ctl.add(t, u)).status, "applied");
  }
  const ids = ctl.getList().map((s) => s.id);

  const tile0 = (els.grid as El).children[0];
  const controls = tile0.children.find((c) => c.className === "tile-controls")!;
  assert.deepEqual(controls.children.map((c) => c.className).sort(),
    ["tile-delete", "tile-down", "tile-rename", "tile-up"], "each tile renders its controls");
  assert.ok(controls.children.every((c) => c.tag === "button"), "real buttons (native keyboard activation)");
  assert.equal(controls.children.find((c) => c.className === "tile-up")!.getAttribute("disabled"), "",
    "'move left' is disabled on the first tile");

  tile0.children.find((c) => c.className === "tile-link")!.fire("click");
  assert.deepEqual(opened, ["https://a.test/"], "clicking a tile opens the SANITIZED url");

  controls.children.find((c) => c.className === "tile-rename")!.fire("click");
  await flush();
  assert.equal(ctl.getList().find((s) => s.id === ids[0])!.title, "Renamed");

  assert.equal((await ctl.reorder(ids[2], 0)).status, "applied");
  assert.deepEqual(ctl.getList().map((s) => s.title), ["C", "Renamed", "B"]);
  assert.equal((await ctl.remove(ids[1])).status, "applied");
  assert.deepEqual(ctl.getList().map((s) => s.title), ["C", "Renamed"]);
  assert.deepEqual(persisted(b).map((s) => s.title), ["C", "Renamed"]);
});

test("a READ ERROR must NOT authorize overwriting the unknown saved record (T5-05a)", async () => {
  const b = backing({ [SHORTCUT_STORAGE_KEY]: { version: 1, rev: 3, ops: [],
    shortcuts: [{ id: "keep", title: "Real Saved Site", url: "https://saved.test/" }] } });
  const mr = mockRuntime();
  registerShortcutStore(mr.runtime, adapterOver(b), opIds("sc"));
  const els = makeEls();
  const ctl = new HomeController(fakeDoc(), els.els, adapterOver(b), { openUrl: () => {} },
    transportFor(mr), opIds("U"));
  b.failGets = true; // reads throw; writes would still succeed
  await ctl.init();

  assert.equal(ctl.canMutate(), false, "an unreadable store disables mutations");
  assert.notEqual(els.error.textContent, "", "an explicit error is shown");
  const r = await ctl.add("Injected", "https://evil-overwrite.test");
  assert.deepEqual(r, { status: "rejected", error: "unreadable" });
  assert.equal(b.sets, 0, "no write was even attempted");
  assert.deepEqual(persistedUrls(b), ["https://saved.test/"], "saved data was NOT overwritten");
});

test("a missing storage API surfaces an EXPLICIT error (no silent no-op) (T5-05c)", async () => {
  const b = backing();
  const mr = mockRuntime();
  registerShortcutStore(mr.runtime, adapterOver(b, { supported: false }), opIds("sc"));
  const els = makeEls();
  const ctl = new HomeController(fakeDoc(), els.els, adapterOver(b, { supported: false }),
    { openUrl: () => {} }, transportFor(mr), opIds("N"));
  await ctl.init();

  assert.equal(ctl.canMutate(), false);
  assert.match(els.error.textContent, /unavailable/i, "reported explicitly");
  assert.deepEqual(await ctl.add("X", "https://x.test"), { status: "rejected", error: "unsupported" });
  assert.equal(b.sets, 0, "and must not silently no-op as if it saved");
});

test("a missing runtime.sendMessage is an EXPLICIT failure, not a silent no-op", async () => {
  const b = backing();
  const els = makeEls();
  const ctl = new HomeController(fakeDoc(), els.els, adapterOver(b), { openUrl: () => {} },
    { supported: false, send: async () => undefined }, opIds("M"));
  await ctl.init();
  assert.deepEqual(await ctl.add("X", "https://x.test"), { status: "rejected", error: "unsupported" });
  assert.equal(b.sets, 0);
});

test("the form is cleared ONLY after a CONFIRMED commit (T5-05d)", async () => {
  const b = backing();
  const { pages } = profile(b, ["A"]);
  const [a] = pages;
  await a.ctl.init();
  a.titleInput.value = "Good";
  a.urlInput.value = "good.test";        // bare host: normalized to https://
  a.ctl.wire();
  a.addButton.fire("click");
  await flush();
  assert.equal(a.titleInput.value, "", "form cleared after a confirmed persist");
  assert.deepEqual(persistedUrls(b), ["https://good.test/"]);
});

test("an UNKNOWN-COMMIT keeps the user's input (it is not a confirmed save)", async () => {
  const b = backing();
  const mr = mockRuntime();
  addBackgroundJsListener(mr); // no owner: nothing can ever be confirmed
  const els = makeEls();
  const ctl = new HomeController(fakeDoc(), els.els, adapterOver(b), { openUrl: () => {} },
    transportFor(mr), opIds("K"));
  await ctl.init();
  els.titleInput.value = "Unsure";
  els.urlInput.value = "https://unsure.test";
  ctl.wire();
  els.addButton.fire("click");
  await flush();
  assert.equal(els.titleInput.value, "Unsure", "input retained when the outcome is unknown");
  assert.equal(els.urlInput.value, "https://unsure.test");
});

test("OPENING THE PAGE PERFORMS NO NETWORK ACCESS (fetch/XHR forbidden)", async () => {
  const g = globalThis as Record<string, unknown>;
  const savedFetch = g.fetch, savedXHR = g.XMLHttpRequest;
  let hits = 0;
  g.fetch = () => { hits++; throw new Error("network access on home open (fetch)"); };
  g.XMLHttpRequest = function () { hits++; throw new Error("network access on home open (XHR)"); } as unknown;
  try {
    const b = backing({ [SHORTCUT_STORAGE_KEY]: { version: 1, rev: 1, ops: [],
      shortcuts: [{ id: "a", title: "Cached", url: "https://a.test/" }] } });
    const { pages } = profile(b, ["A"]);
    const [a] = pages;
    await a.ctl.init();
    a.ctl.render();
    assert.equal(tileInitial(a.ctl.getList()[0]), "C", "local first-letter icon, no favicon fetch");
    assert.equal(hits, 0, "no fetch/XHR when the home page opens");
  } finally {
    g.fetch = savedFetch;
    g.XMLHttpRequest = savedXHR;
  }
});

test("loadDoc distinguishes ok / unreadable / unsupported", async () => {
  assert.equal((await loadDoc(adapterOver(backing()))).status, "ok", "absent value => ok/fresh");
  const bad = backing(); bad.failGets = true;
  assert.equal((await loadDoc(adapterOver(bad))).status, "unreadable");
  assert.equal((await loadDoc(adapterOver(backing(), { supported: false }))).status, "unsupported");
});

test("migrateHomeDoc drops non-http(s) tiles, preserves rev, and migrates a legacy array", () => {
  const doc = migrateHomeDoc({ version: 1, rev: 7, ops: [{ opId: "o1", rev: 7 }], shortcuts: [
    { id: "a", title: "Good", url: "https://good.test/" },
    { id: "b", title: "Evil", url: "javascript:alert(1)" }
  ] });
  assert.equal(doc.rev, 7);
  assert.deepEqual(doc.shortcuts.map((s) => s.url), ["https://good.test/"]);
  assert.deepEqual(doc.ops, [{ opId: "o1", rev: 7 }]);

  // Legacy profiles stored a bare array with no rev and no journal.
  const legacy = migrateHomeDoc([{ id: "x", title: "Old", url: "http://old.test/" }]);
  assert.equal(legacy.rev, 0);
  assert.deepEqual(legacy.ops, []);
  assert.deepEqual(legacy.shortcuts.map((s) => s.url), ["http://old.test/"]);

  assert.deepEqual(migrateHomeDoc(undefined), { version: 1, rev: 0, shortcuts: [], ops: [] });
});
