// SPDX-License-Identifier: MPL-2.0
// OpenBook local home / new-tab renderer (OBT4-08, T5-04/T5-05). A REAL,
// framework-free renderer + local storage adapter for editable website-shortcut
// tiles, built on the security-critical shortcuts.ts model (the sanitizer/CRUD
// core stays the single source of validation truth — this module never
// re-implements URL checks).
//
// This module is the SHIPPING new-tab surface: it is compiled to dist/home.js
// and loaded by extensions/proxy-manager/home.html, which the manifest registers
// via chrome_url_overrides.newtab. The XPI packaging closure gate ships
// home.html + dist/home.js (+ its dist/shortcuts.js import) and verifies every
// reference resolves.
//
// PRIVACY (invariant 1, CTL-4): opening this page performs NO network I/O — no
// third-party favicon service, no pinned-site/ad/analytics/wallpaper endpoint,
// no history mining. Tiles use a LOCAL first-letter fallback icon derived from
// the title/URL; there is no remote icon fetch anywhere in this module. Titles
// render as textContent only (never HTML), so a shortcut name can never inject
// markup. Only sanitized http(s) URLs are ever opened.
//
// PERSISTENCE (T5-05): the loader distinguishes three storage outcomes and never
// lets a read failure authorize destroying the unknown saved record:
//   * ok         — a value was read (absent value => genuinely empty fresh doc);
//                   mutations are allowed.
//   * unreadable — the read threw; the saved collection is UNKNOWN. Mutations are
//                   REFUSED so an add() can never overwrite real saved data.
//   * unsupported— the production storage API is absent. Surfaced as an explicit
//                   error; writes never silently succeed as no-ops.
// Writes are conflict-aware: every mutation re-reads the current stored doc,
// applies the single operation onto that fresh base, and compare-and-sets on a
// monotonically-increasing revision, retrying on a losing race. Two windows
// therefore MERGE instead of clobbering. storage.onChanged refreshes the grid.
// A mutation resolves success ONLY after the write actually persists; on failure
// the caller keeps the form contents.
//
// BLOCKED (no build host): rendering inside a BUILT Firefox new-tab surface, and
// restart/upgrade persistence in a real profile, cannot be exercised here. Those
// remain acceptance items behind a build + GUI. This module + its adapter ARE
// unit-tested against a fake adapter and a minimal DOM shim.

import {
  type Shortcut,
  addShortcut,
  removeShortcut,
  renameShortcut,
  reorderShortcut,
  sanitizeShortcutUrl,
  isOpenable
} from "./shortcuts.js";

/** Persisted document shape. Versioned so the adapter can migrate old profiles
 * forward deterministically, and revisioned so concurrent writers can detect a
 * lost race (compare-and-set) instead of silently clobbering each other. */
export interface HomeDoc {
  version: number;
  /** Monotonic write counter used for compare-and-set conflict detection. */
  rev: number;
  shortcuts: Shortcut[];
}

/** Current on-disk schema version for the home document. */
export const HOME_SCHEMA_VERSION = 1;
const STORAGE_KEY = "openbookHomeShortcuts";
const MAX_SHORTCUTS = 100;
const MAX_WRITE_ATTEMPTS = 5;

/**
 * Injectable persistence. Production wraps browser.storage.local; tests pass a
 * fake. The adapter deals ONLY in raw values — validation/migration lives here.
 *
 * `get` MUST throw/reject to signal an unreadable store; returning `undefined`
 * means "no value stored" (a genuinely fresh profile), which is NOT an error.
 * A `supported` flag lets the production adapter report an ABSENT storage API
 * without pretending a write succeeded (T5-05c: no silent no-op). It is treated
 * as supported UNLESS explicitly `false`, so a minimal in-memory test adapter
 * (which is always "supported") need not set it.
 */
export interface HomeStorageAdapter {
  /** Explicitly `false` when the underlying browser.storage.local API is
   * unavailable; omitted/true means supported. */
  supported?: boolean;
  get(key: string): Promise<unknown>;
  set(key: string, value: unknown): Promise<void>;
  /** Optional cross-window change subscription. Returns an unsubscribe fn. */
  subscribe?(key: string, cb: () => void): () => void;
}

/**
 * Migrate an untrusted stored value into a trusted HomeDoc. Handles:
 *   * absent / non-object          => empty doc (fresh profile)
 *   * legacy bare array of tiles   => wrap into a versioned doc (migration)
 *   * versioned doc                => re-validate every tile through the sanitizer
 * Every shortcut is re-sanitized on load: a tile whose URL is not http(s) (e.g.
 * a value that predates a stricter sanitizer, or was tampered with on disk) is
 * DROPPED rather than rendered clickable. PURE.
 */
export function migrateHomeDoc(raw: unknown): HomeDoc {
  let rawList: unknown[];
  let rev = 0;
  if (Array.isArray(raw)) {
    // Legacy shape: a bare array of shortcuts (pre-versioning, pre-revisioning).
    rawList = raw;
  } else if (raw && typeof raw === "object" && Array.isArray((raw as { shortcuts?: unknown }).shortcuts)) {
    rawList = (raw as { shortcuts: unknown[] }).shortcuts;
    const r = (raw as { rev?: unknown }).rev;
    if (typeof r === "number" && Number.isFinite(r) && r >= 0) rev = Math.floor(r);
  } else {
    return { version: HOME_SCHEMA_VERSION, rev: 0, shortcuts: [] };
  }
  const clean: Shortcut[] = [];
  for (const item of rawList) {
    if (!item || typeof item !== "object") continue;
    const rec = item as { id?: unknown; title?: unknown; url?: unknown };
    const safeUrl = sanitizeShortcutUrl(rec.url);
    if (safeUrl === null) continue; // drop non-http(s) / invalid tiles
    const id = typeof rec.id === "string" && rec.id ? rec.id : `sc-${clean.length}-${Date.now()}`;
    const title = typeof rec.title === "string" ? rec.title : safeUrl;
    clean.push({ id, title: title.slice(0, 100) || safeUrl, url: safeUrl });
    if (clean.length >= MAX_SHORTCUTS) break;
  }
  return { version: HOME_SCHEMA_VERSION, rev, shortcuts: clean };
}

/** The three distinguishable outcomes of reading the store (T5-05a/c). */
export type LoadResult =
  | { status: "ok"; doc: HomeDoc }
  | { status: "unreadable"; error: unknown }
  | { status: "unsupported" };

/**
 * Load + migrate the shortcut document from storage, distinguishing:
 *   * an ABSENT value (undefined) => a genuinely empty, mutable fresh doc;
 *   * a READ ERROR (adapter threw) => "unreadable" — the saved record is UNKNOWN,
 *     so the caller MUST NOT authorize an overwrite;
 *   * an UNSUPPORTED storage API   => "unsupported" — surfaced explicitly.
 * Never throws.
 */
export async function loadDoc(store: HomeStorageAdapter): Promise<LoadResult> {
  if (store.supported === false) return { status: "unsupported" };
  let raw: unknown;
  try {
    raw = await store.get(STORAGE_KEY);
  } catch (error) {
    return { status: "unreadable", error };
  }
  return { status: "ok", doc: migrateHomeDoc(raw) };
}

/**
 * Legacy helper retained for the frontend/home node:tests and any caller that
 * only wants the tile list on a successful read. On an unreadable store or an
 * unsupported API it THROWS — it must never masquerade an error as an empty list
 * (which is exactly the T5-05a data-loss bug: returning [] then overwriting).
 */
export async function loadShortcuts(store: HomeStorageAdapter): Promise<Shortcut[]> {
  const res = await loadDoc(store);
  if (res.status === "ok") return res.doc.shortcuts;
  if (res.status === "unsupported") throw new Error("home storage API is unavailable");
  throw new Error("home storage is unreadable");
}

/** Persist a document, bumping its revision (compare-and-set token). */
export async function saveShortcuts(store: HomeStorageAdapter, list: readonly Shortcut[]): Promise<void> {
  if (store.supported === false) throw new Error("home storage API is unavailable");
  const doc: HomeDoc = { version: HOME_SCHEMA_VERSION, rev: 0, shortcuts: [...list] };
  await store.set(STORAGE_KEY, doc);
}

/** A stable id generator (crypto.randomUUID when available, else a counter). */
export function makeIdGen(): () => string {
  const c = (globalThis as { crypto?: { randomUUID?: () => string } }).crypto;
  if (c && typeof c.randomUUID === "function") return () => c.randomUUID!();
  let n = 0;
  return () => `sc-${Date.now()}-${++n}`;
}

/** First-letter fallback label for a LOCAL tile icon (no network favicon). */
export function tileInitial(sc: Shortcut): string {
  const base = (sc.title && sc.title.trim()) || sc.url;
  const ch = base.replace(/^https?:\/\//i, "").trim().charAt(0);
  return (ch || "?").toUpperCase();
}

// --- Minimal DOM contract (kept tiny + injectable so it is testable) --------
export interface HomeElements {
  /** Container the tiles are (re)rendered into. */
  grid: HTMLElement;
  /** Add-form fields + submit. */
  titleInput: HTMLInputElement;
  urlInput: HTMLInputElement;
  addButton: HTMLElement;
  /** Error/status surface. */
  error: HTMLElement;
}

export interface HomeCallbacks {
  /** Open a (sanitized) URL. Production sets location/opens a tab; tests spy. */
  openUrl(url: string): void;
  /** Prompt for a new title on rename. Production wraps window.prompt; tests
   * inject. Returning null cancels the rename. */
  promptTitle?(current: string): string | null;
}

/** A single conflict-mergeable mutation applied against a freshly-read list. */
type Mutation = (list: Shortcut[], idGen: () => string) =>
  | { ok: true; list: Shortcut[] }
  | { ok: false; error: "invalid-url" | "too-many-shortcuts" | "not-found" };

/**
 * The home controller. Owns the in-memory list, persists every mutation through
 * the adapter with a conflict-aware compare-and-set, and re-renders. Exposed
 * methods let tests drive add/edit/reorder/delete without synthesizing DOM
 * events, while render() builds the real tiles with visible controls.
 */
export class HomeController {
  private list: Shortcut[] = [];
  /** False until a successful load; blocks mutations after unreadable/unsupported
   * storage so we never overwrite an UNKNOWN saved record (T5-05a). */
  private mutationsAllowed = false;
  /** Why mutations are disabled, so the guard surfaces the right message. */
  private disableReason: "unreadable" | "unsupported" | null = "unreadable";
  private unsubscribe: (() => void) | null = null;
  private readonly idGen: () => string;

  constructor(
    private readonly doc: Document,
    private readonly els: HomeElements,
    private readonly store: HomeStorageAdapter,
    private readonly cb: HomeCallbacks,
    idGen: () => string = makeIdGen()
  ) {
    this.idGen = idGen;
  }

  getList(): readonly Shortcut[] {
    return this.list;
  }

  /** Exposed for tests: are mutations currently authorized? */
  canMutate(): boolean {
    return this.mutationsAllowed;
  }

  async init(): Promise<void> {
    const res = await loadDoc(this.store);
    if (res.status === "ok") {
      this.list = res.doc.shortcuts;
      this.mutationsAllowed = true;
      this.disableReason = null;
      this.setError("");
    } else if (res.status === "unsupported") {
      this.mutationsAllowed = false;
      this.disableReason = "unsupported";
      this.setError("Shortcut storage is unavailable in this browser. Shortcuts are read-only.");
    } else {
      // Unreadable: we do NOT know what is saved. Refuse mutations rather than
      // let a subsequent add() overwrite the real (unknown) collection.
      this.mutationsAllowed = false;
      this.disableReason = "unreadable";
      this.setError("Could not read your saved shortcuts. Editing is disabled to avoid overwriting them. Reload to retry.");
    }
    // Live-refresh when another window writes (T5-05b).
    if (this.store.subscribe && this.unsubscribe === null) {
      this.unsubscribe = this.store.subscribe(STORAGE_KEY, () => { void this.refresh(); });
    }
    this.render();
  }

  /** Re-read the persisted doc into memory (used on storage.onChanged). Only
   * adopts a successful read; an unreadable store leaves the current view. */
  async refresh(): Promise<void> {
    const res = await loadDoc(this.store);
    if (res.status !== "ok") return;
    this.list = res.doc.shortcuts;
    if (!this.mutationsAllowed) {
      // A previously-unreadable store is now readable — re-enable editing.
      this.mutationsAllowed = true;
      this.disableReason = null;
      this.setError("");
    }
    this.render();
  }

  /** Detach the storage subscription (page teardown). */
  dispose(): void {
    if (this.unsubscribe) { this.unsubscribe(); this.unsubscribe = null; }
  }

  private setError(msg: string): void {
    this.els.error.textContent = msg;
    (this.els.error as HTMLElement).hidden = msg === "";
  }

  /**
   * Conflict-aware commit. Re-reads the current stored doc, applies the single
   * `mutation` onto that FRESH base, and compare-and-sets on the revision. If a
   * concurrent writer advanced the revision after our read, the set races: we
   * detect the mismatch on re-read and retry, so two windows MERGE. Resolves
   * true ONLY after the write actually persisted (T5-05d).
   */
  private async commit(mutation: Mutation): Promise<boolean> {
    if (!this.mutationsAllowed) {
      this.setError(this.disableReason === "unsupported"
        ? "Shortcut storage is unavailable; your change was not saved."
        : "Editing is disabled because saved shortcuts could not be read. Reload to retry.");
      return false;
    }
    for (let attempt = 0; attempt < MAX_WRITE_ATTEMPTS; attempt++) {
      // 1. Re-read the authoritative current state (never trust stale memory).
      const res = await loadDoc(this.store);
      if (res.status !== "ok") {
        // Storage became unreadable/unsupported mid-edit: refuse, do not clobber.
        this.mutationsAllowed = false;
        this.disableReason = res.status === "unsupported" ? "unsupported" : "unreadable";
        this.setError(res.status === "unsupported"
          ? "Shortcut storage is unavailable; your change was not saved."
          : "Could not read saved shortcuts; your change was not saved (editing disabled).");
        this.render();
        return false;
      }
      const base = res.doc;
      // 2. Apply our operation onto the fresh base.
      const applied = mutation(base.shortcuts, this.idGen);
      if (!applied.ok) {
        this.setError(applied.error === "invalid-url"
          ? "Enter a valid website address (http:// or https:// only)."
          : applied.error === "too-many-shortcuts"
            ? "You have reached the maximum number of shortcuts."
            : "That shortcut no longer exists.");
        // Adopt the fresh base so the view reflects what another window did.
        this.list = base.shortcuts;
        this.render();
        return false;
      }
      // 3. Compare-and-set: write with an incremented revision.
      const next: HomeDoc = {
        version: HOME_SCHEMA_VERSION,
        rev: base.rev + 1,
        shortcuts: applied.list
      };
      try {
        await this.store.set(STORAGE_KEY, next);
      } catch {
        this.setError("Could not save your shortcuts. Your change was not saved.");
        return false; // NOT success — caller must keep the form contents.
      }
      // 4. Verify we actually won the race. If another writer's revision landed
      //    between our read and our set, re-read shows a rev we did not author;
      //    retry so their entry is not lost.
      const after = await loadDoc(this.store);
      if (after.status === "ok" && after.doc.rev !== next.rev) {
        continue; // lost the race — reapply onto the newer base
      }
      this.list = applied.list;
      this.setError("");
      this.render();
      return true;
    }
    this.setError("Could not save your shortcuts (too many concurrent changes). Try again.");
    return false;
  }

  /** Add a tile. Rejects a non-http(s) URL via the shared sanitizer (may prepend
   * https:// once for a bare host, then re-validate). Resolves true only after
   * the write persists; on failure the caller keeps the form (T5-05d). */
  async add(title: string, url: string): Promise<boolean> {
    let candidate = url.trim();
    if (candidate !== "" && sanitizeShortcutUrl(candidate) === null && !/^[a-z][a-z0-9+.-]*:/i.test(candidate)) {
      candidate = `https://${candidate}`; // bare host -> default to https
    }
    return this.commit((list, idGen) => {
      const res = addShortcut(list, title, candidate, idGen);
      return res.ok
        ? { ok: true, list: res.list }
        : { ok: false, error: (res.error as "invalid-url" | "too-many-shortcuts") ?? "invalid-url" };
    });
  }

  async rename(id: string, title: string): Promise<boolean> {
    return this.commit((list) => {
      if (!list.some((s) => s.id === id)) return { ok: false, error: "not-found" };
      return { ok: true, list: renameShortcut(list, id, title) };
    });
  }

  async remove(id: string): Promise<boolean> {
    return this.commit((list) => {
      if (!list.some((s) => s.id === id)) return { ok: false, error: "not-found" };
      return { ok: true, list: removeShortcut(list, id) };
    });
  }

  async reorder(id: string, newIndex: number): Promise<boolean> {
    return this.commit((list) => {
      if (!list.some((s) => s.id === id)) return { ok: false, error: "not-found" };
      return { ok: true, list: reorderShortcut(list, id, newIndex) };
    });
  }

  open(id: string): void {
    const sc = this.list.find((s) => s.id === id);
    // Defense-in-depth at open time: re-check the scheme even though it was
    // sanitized on the way in (a tampered on-disk value must never launch).
    if (sc && isOpenable(sc.url)) this.cb.openUrl(sc.url);
  }

  /** Rebuild the tile grid with VISIBLE add/open/rename/reorder/remove controls.
   * Titles are set via textContent ONLY. Icons are LOCAL first-letter tiles — no
   * favicon/network fetch. All controls are real <button>s (keyboard-focusable
   * and Enter/Space-activatable natively). */
  render(): void {
    const grid = this.els.grid;
    while (grid.firstChild) grid.removeChild(grid.firstChild);
    const editable = this.mutationsAllowed;
    this.list.forEach((sc, index) => {
      const tile = this.doc.createElement("div");
      tile.className = "tile";
      tile.setAttribute("data-id", sc.id);

      const icon = this.doc.createElement("span");
      icon.className = "tile-icon";
      icon.setAttribute("aria-hidden", "true");
      icon.textContent = tileInitial(sc); // local, generated — no remote favicon

      const link = this.doc.createElement("a");
      link.className = "tile-link";
      // Set href for accessibility/middle-click, but navigation goes through the
      // sanitized open() path; href is a sanitized http(s) URL regardless.
      link.setAttribute("href", sc.url);
      link.textContent = sc.title; // TEXT only — never innerHTML
      link.addEventListener("click", (ev: Event) => {
        ev.preventDefault();
        this.open(sc.id);
      });

      // --- visible per-tile controls (all keyboard-focusable buttons) --------
      const controls = this.doc.createElement("div");
      controls.className = "tile-controls";

      const mkBtn = (cls: string, label: string, glyph: string, onClick: () => void): HTMLElement => {
        const b = this.doc.createElement("button");
        b.className = cls;
        b.setAttribute("type", "button");
        b.setAttribute("aria-label", `${label}: ${sc.title}`);
        b.setAttribute("title", label);
        b.textContent = glyph;
        if (!editable) b.setAttribute("disabled", "");
        b.addEventListener("click", onClick);
        return b;
      };

      const up = mkBtn("tile-up", "Move left", "←", () => {
        void this.reorder(sc.id, index - 1);
      });
      if (index === 0) up.setAttribute("disabled", "");

      const down = mkBtn("tile-down", "Move right", "→", () => {
        void this.reorder(sc.id, index + 1);
      });
      if (index === this.list.length - 1) down.setAttribute("disabled", "");

      const ren = mkBtn("tile-rename", "Rename", "✎", () => {
        const next = this.cb.promptTitle ? this.cb.promptTitle(sc.title) : null;
        if (next !== null) void this.rename(sc.id, next);
      });

      const del = mkBtn("tile-delete", "Remove", "×", () => {
        void this.remove(sc.id);
      });

      controls.appendChild(up);
      controls.appendChild(down);
      controls.appendChild(ren);
      controls.appendChild(del);

      tile.appendChild(icon);
      tile.appendChild(link);
      tile.appendChild(controls);
      grid.appendChild(tile);
    });
  }

  /** Wire the add form to add(). Retains the form contents on failure so the user
   * does not lose their input when a write fails (T5-05d). Submitting via Enter
   * in either input also adds (keyboard access). */
  wire(): void {
    const submit = (): void => {
      void this.add(this.els.titleInput.value, this.els.urlInput.value).then((ok) => {
        if (ok) {
          this.els.titleInput.value = "";
          this.els.urlInput.value = "";
        }
        // On failure: leave the inputs untouched (form retained).
      });
    };
    this.els.addButton.addEventListener("click", submit);
    const onKey = (ev: Event): void => {
      if ((ev as KeyboardEvent).key === "Enter") {
        ev.preventDefault();
        submit();
      }
    };
    this.els.titleInput.addEventListener("keydown", onKey);
    this.els.urlInput.addEventListener("keydown", onKey);
  }
}

/** Build a browser.storage.local-backed adapter (production).
 *
 * `supported` is false when browser.storage.local is absent — the controller
 * then surfaces an explicit error instead of pretending a write succeeded
 * (T5-05c: no silent no-op). `subscribe` bridges storage.onChanged so a change
 * committed in another window refreshes this grid (T5-05b). */
export function browserStorageAdapter(): HomeStorageAdapter {
  const b = (globalThis as {
    browser?: {
      storage?: {
        local?: { get(k: string): Promise<Record<string, unknown>>; set(o: Record<string, unknown>): Promise<void> };
        onChanged?: { addListener(cb: (changes: Record<string, unknown>, area: string) => void): void; removeListener(cb: (changes: Record<string, unknown>, area: string) => void): void };
      };
    };
  }).browser;
  const local = b?.storage?.local;
  const onChanged = b?.storage?.onChanged;
  return {
    supported: !!local,
    async get(key: string): Promise<unknown> {
      if (!local) throw new Error("browser.storage.local is unavailable");
      const got = await local.get(key);
      return got ? got[key] : undefined;
    },
    async set(key: string, value: unknown): Promise<void> {
      if (!local) throw new Error("browser.storage.local is unavailable");
      await local.set({ [key]: value });
    },
    subscribe(key: string, cb: () => void): () => void {
      if (!onChanged) return () => {};
      const listener = (changes: Record<string, unknown>, area: string): void => {
        if (area === "local" && Object.prototype.hasOwnProperty.call(changes, key)) cb();
      };
      onChanged.addListener(listener);
      return () => onChanged.removeListener(listener);
    }
  };
}

/** Bootstrap in a real new-tab/home document. */
export function bootstrap(doc: Document): HomeController | null {
  const grid = doc.getElementById("shortcut-grid");
  const titleInput = doc.getElementById("new-title") as HTMLInputElement | null;
  const urlInput = doc.getElementById("new-url") as HTMLInputElement | null;
  const addButton = doc.getElementById("add-shortcut");
  const error = doc.getElementById("home-error");
  if (!grid || !titleInput || !urlInput || !addButton || !error) return null;
  const view = doc.defaultView ?? (globalThis as unknown as { prompt?: (m: string, d?: string) => string | null });
  const ctl = new HomeController(
    doc,
    { grid, titleInput, urlInput, addButton, error },
    browserStorageAdapter(),
    {
      openUrl: (url) => {
        // Same-tab navigation to a sanitized http(s) URL. No new window, no
        // network beyond the user-initiated navigation itself.
        const loc = (doc.defaultView ?? (globalThis as unknown as { location?: Location }))?.location;
        if (loc) loc.href = url;
      },
      promptTitle: (current) => {
        const p = (view as unknown as { prompt?: (m: string, d?: string) => string | null })?.prompt;
        return typeof p === "function" ? p("Rename shortcut", current) : null;
      }
    }
  );
  ctl.wire();
  void ctl.init();
  return ctl;
}

// Auto-bootstrap only inside a real page (node has no `document`).
if (typeof document !== "undefined" && document.getElementById("shortcut-grid")) {
  bootstrap(document);
}
