// SPDX-License-Identifier: MPL-2.0
// OpenBook local home / new-tab renderer (OBT4-08). A REAL, framework-free
// renderer + local storage adapter for editable website-shortcut tiles, built
// on the security-critical shortcuts.ts model (the sanitizer/CRUD core stays the
// single source of validation truth — this module never re-implements URL
// checks). Add / edit / reorder / delete, persisted through an INJECTABLE
// storage adapter (browser.storage.local in production; a fake in tests).
//
// PRIVACY (invariant 1, CTL-4): opening this page performs NO network I/O — no
// third-party favicon service, no pinned-site/ad/analytics/wallpaper endpoint,
// no history mining. Tiles use a LOCAL first-letter fallback icon derived from
// the title/URL; there is no remote icon fetch anywhere in this module. Titles
// render as textContent only (never HTML), so a shortcut name can never inject
// markup. Only sanitized http(s) URLs are ever opened.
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
 * forward deterministically (never silently drop or mis-shape user data). */
export interface HomeDoc {
  version: number;
  shortcuts: Shortcut[];
}

/** Current on-disk schema version for the home document. */
export const HOME_SCHEMA_VERSION = 1;
const STORAGE_KEY = "openbookHomeShortcuts";
const MAX_SHORTCUTS = 100;

/** Injectable persistence. Production wraps browser.storage.local; tests pass a
 * fake. The adapter deals ONLY in raw values — validation/migration lives here. */
export interface HomeStorageAdapter {
  get(key: string): Promise<unknown>;
  set(key: string, value: unknown): Promise<void>;
}

/**
 * Migrate an untrusted stored value into a trusted HomeDoc. Handles:
 *   * absent / non-object          => empty doc (fresh profile)
 *   * legacy bare array of tiles   => wrap into {version, shortcuts} (migration)
 *   * versioned doc                => re-validate every tile through the sanitizer
 * Every shortcut is re-sanitized on load: a tile whose URL is not http(s) (e.g.
 * a value that predates a stricter sanitizer, or was tampered with on disk) is
 * DROPPED rather than rendered clickable. PURE.
 */
export function migrateHomeDoc(raw: unknown): HomeDoc {
  let rawList: unknown[];
  if (Array.isArray(raw)) {
    // Legacy shape: a bare array of shortcuts (pre-versioning).
    rawList = raw;
  } else if (raw && typeof raw === "object" && Array.isArray((raw as { shortcuts?: unknown }).shortcuts)) {
    rawList = (raw as { shortcuts: unknown[] }).shortcuts;
  } else {
    return { version: HOME_SCHEMA_VERSION, shortcuts: [] };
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
  return { version: HOME_SCHEMA_VERSION, shortcuts: clean };
}

/** Load + migrate the shortcut list from storage. Never throws on bad data. */
export async function loadShortcuts(store: HomeStorageAdapter): Promise<Shortcut[]> {
  let raw: unknown;
  try {
    raw = await store.get(STORAGE_KEY);
  } catch {
    return []; // storage unreadable: render an empty grid, do not crash the page
  }
  return migrateHomeDoc(raw).shortcuts;
}

/** Persist the current list as a versioned document. */
export async function saveShortcuts(store: HomeStorageAdapter, list: readonly Shortcut[]): Promise<void> {
  const doc: HomeDoc = { version: HOME_SCHEMA_VERSION, shortcuts: [...list] };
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
}

/**
 * The home controller. Owns the in-memory list, persists every mutation through
 * the adapter, and re-renders. Exposed methods let tests drive add/edit/reorder/
 * delete without synthesizing DOM events, while render() builds the real tiles.
 */
export class HomeController {
  private list: Shortcut[] = [];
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

  async init(): Promise<void> {
    this.list = await loadShortcuts(this.store);
    this.render();
  }

  private setError(msg: string): void {
    this.els.error.textContent = msg;
    (this.els.error as HTMLElement).hidden = msg === "";
  }

  private async commit(next: Shortcut[]): Promise<void> {
    this.list = next;
    try {
      await saveShortcuts(this.store, this.list);
    } catch {
      this.setError("Could not save your shortcuts. Changes may not persist.");
    }
    this.render();
  }

  /** Add a tile. Rejects a non-http(s) URL via the shared sanitizer (may prepend
   * https:// once for a bare host, then re-validate). */
  async add(title: string, url: string): Promise<boolean> {
    let candidate = url.trim();
    if (candidate !== "" && sanitizeShortcutUrl(candidate) === null && !/^[a-z][a-z0-9+.-]*:/i.test(candidate)) {
      candidate = `https://${candidate}`; // bare host -> default to https
    }
    const res = addShortcut(this.list, title, candidate, this.idGen);
    if (!res.ok) {
      this.setError(res.error === "invalid-url"
        ? "Enter a valid website address (http:// or https:// only)."
        : "You have reached the maximum number of shortcuts.");
      return false;
    }
    this.setError("");
    await this.commit(res.list);
    return true;
  }

  async rename(id: string, title: string): Promise<void> {
    await this.commit(renameShortcut(this.list, id, title));
  }

  async remove(id: string): Promise<void> {
    await this.commit(removeShortcut(this.list, id));
  }

  async reorder(id: string, newIndex: number): Promise<void> {
    await this.commit(reorderShortcut(this.list, id, newIndex));
  }

  open(id: string): void {
    const sc = this.list.find((s) => s.id === id);
    // Defense-in-depth at open time: re-check the scheme even though it was
    // sanitized on the way in (a tampered on-disk value must never launch).
    if (sc && isOpenable(sc.url)) this.cb.openUrl(sc.url);
  }

  /** Rebuild the tile grid. Titles are set via textContent ONLY. Icons are LOCAL
   * first-letter tiles — no favicon/network fetch. */
  render(): void {
    const grid = this.els.grid;
    while (grid.firstChild) grid.removeChild(grid.firstChild);
    for (const sc of this.list) {
      const tile = this.doc.createElement("div");
      tile.className = "tile";
      tile.setAttribute("data-id", sc.id);

      const icon = this.doc.createElement("span");
      icon.className = "tile-icon";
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

      const del = this.doc.createElement("button");
      del.className = "tile-delete";
      del.setAttribute("type", "button");
      del.setAttribute("aria-label", "Remove shortcut");
      del.textContent = "×";
      del.addEventListener("click", () => { void this.remove(sc.id); });

      tile.appendChild(icon);
      tile.appendChild(link);
      tile.appendChild(del);
      grid.appendChild(tile);
    }
  }

  /** Wire the add form to add(). */
  wire(): void {
    this.els.addButton.addEventListener("click", () => {
      void this.add(this.els.titleInput.value, this.els.urlInput.value).then((ok) => {
        if (ok) {
          this.els.titleInput.value = "";
          this.els.urlInput.value = "";
        }
      });
    });
  }
}

/** Build a browser.storage.local-backed adapter (production). */
export function browserStorageAdapter(): HomeStorageAdapter {
  const b = (globalThis as {
    browser?: { storage?: { local?: { get(k: string): Promise<Record<string, unknown>>; set(o: Record<string, unknown>): Promise<void> } } };
  }).browser;
  const local = b?.storage?.local;
  return {
    async get(key: string): Promise<unknown> {
      if (!local) return undefined;
      const got = await local.get(key);
      return got ? got[key] : undefined;
    },
    async set(key: string, value: unknown): Promise<void> {
      if (!local) return;
      await local.set({ [key]: value });
    }
  };
}

/** Bootstrap in a real new-tab/home document. */
export function bootstrap(doc: Document): void {
  const grid = doc.getElementById("shortcut-grid");
  const titleInput = doc.getElementById("new-title") as HTMLInputElement | null;
  const urlInput = doc.getElementById("new-url") as HTMLInputElement | null;
  const addButton = doc.getElementById("add-shortcut");
  const error = doc.getElementById("home-error");
  if (!grid || !titleInput || !urlInput || !addButton || !error) return;
  const ctl = new HomeController(
    doc,
    { grid, titleInput, urlInput, addButton, error },
    browserStorageAdapter(),
    {
      openUrl: (url) => {
        // Same-tab navigation to a sanitized http(s) URL. No new window, no
        // network beyond the user-initiated navigation itself.
        (doc.defaultView ?? (globalThis as unknown as { location?: Location }))?.location &&
          ((doc.defaultView as unknown as { location: { href: string } }).location.href = url);
      }
    }
  );
  ctl.wire();
  void ctl.init();
}

// Auto-bootstrap only inside a real page (node has no `document`).
if (typeof document !== "undefined" && document.getElementById("shortcut-grid")) {
  bootstrap(document);
}
