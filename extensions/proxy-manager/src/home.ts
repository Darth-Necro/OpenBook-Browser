// SPDX-License-Identifier: MPL-2.0
// OpenBook local home / new-tab renderer (OBT4-08, T5-04/T5-05, OB6-06). A REAL,
// framework-free renderer built on the security-critical shortcuts.ts model (the
// sanitizer/CRUD core stays the single source of validation truth — this module
// never re-implements URL checks).
//
// This module is the SHIPPING home surface: it compiles to dist/home.js and is
// loaded by extensions/proxy-manager/home.html, which the manifest registers as
// BOTH the new-tab page (chrome_url_overrides.newtab) and the browser home page
// (chrome_settings_overrides.homepage). The XPI packaging closure gate ships
// home.html + dist/home.js (+ its dist/shortcuts.js and dist/shortcutstore.js
// imports) and verifies every reference resolves.
//
// PRIVACY (invariant 1, CTL-4): opening this page performs NO network I/O — no
// third-party favicon service, no pinned-site/ad/analytics/wallpaper endpoint,
// no history mining. Tiles use a LOCAL first-letter fallback icon derived from
// the title/URL; there is no remote icon fetch anywhere in this module. Titles
// render as textContent only (never HTML), so a shortcut name can never inject
// markup. Only sanitized http(s) URLs are ever opened.
//
// READS (T5-05) go straight to browser.storage.local through the shared adapter
// in shortcutstore.ts, which distinguishes three outcomes and never lets a read
// failure authorize destroying the unknown saved record:
//   * ok         — a value was read (absent value => genuinely empty fresh doc);
//                   mutations are allowed.
//   * unreadable — the read threw; the saved collection is UNKNOWN. Mutations are
//                   REFUSED so an add() can never overwrite real saved data.
//   * unsupported— the production storage API is absent. Surfaced as an explicit
//                   error; writes never silently succeed as no-ops.
//
// WRITES (OB6-06) do NOT happen here. This page owns no write path at all: every
// mutation is sent with a stable op id to the single serialized owner in the
// background page (src/shortcutstore.ts) via browser.runtime.sendMessage. The
// page-side compare-and-set this module used to run was unsound — two pages
// could both read rev N, both write rev N+1, and both be told "saved" while only
// one record survived. See shortcutstore.ts for the owner's contract.
//
// Because Firefox resolves runtime.sendMessage with Promise.race over EVERY
// onMessage listener that answers (ExtensionChild.sys.mjs, MessageEvent.emit),
// and background.js answers every message from this extension, the owner's reply
// is not guaranteed to be the one we receive. So a reply that is not ours is not
// treated as a failure: the persisted op journal is consulted instead, the same
// op id is retried (the owner makes a replay idempotent), and if the outcome
// still cannot be established the caller is told UNKNOWN-COMMIT explicitly —
// never "saved".
//
// BLOCKED (acceptance, not implementation): rendering inside a BUILT Firefox
// new-tab/home surface and restart persistence in a real profile are acceptance
// items behind an installed browser. This module, the owner, and the wire
// protocol between them ARE unit-tested against a DOM shim, a fake storage
// adapter, and a mocked browser.runtime that reproduces Firefox's Promise.race
// listener dispatch.

import { type Shortcut, sanitizeShortcutUrl, isOpenable } from "./shortcuts.js";
import {
  type HomeStorageAdapter,
  type ShortcutError,
  type ShortcutMutateRequest,
  type ShortcutMutateResponse,
  type ShortcutOp,
  SHORTCUT_MUTATE,
  SHORTCUT_STORAGE_KEY,
  browserStorageAdapter,
  loadDoc,
  makeIdGen,
  parseMutateResponse
} from "./shortcutstore.js";

/** How many times a single logical mutation is sent (same op id both times). */
const MAX_SEND_ATTEMPTS = 2;
/** How many confirming journal reads are made before giving up on an answer. */
const MAX_CONFIRM_READS = 3;

/**
 * Normalize what a user typed into something the shared sanitizer accepts.
 * Returns the SANITIZED url, or null when the input is not salvageable.
 *
 *   * already a valid http(s) URL          -> returned sanitized
 *   * "example.com", "example.com/path"    -> retried once with https:// prepended
 *   * "localhost:8080", "example.com:8443" -> ALSO retried (OB6-06 follow-up): the
 *     URL parser reads "localhost:8080" as scheme "localhost", so the old
 *     "does it look like it has a scheme?" test wrongly classified a bare
 *     host:port as an explicit non-http scheme and rejected it outright.
 *   * anything carrying a REAL scheme (javascript:, data:, file:, about:,
 *     chrome:, ftp:, mailto:) -> null. These are NOT retried: prepending
 *     https:// to "file:///etc/passwd" would silently turn an address the
 *     sanitizer rejected into the accepted URL https://file///etc/passwd.
 */
export function normalizeTypedUrl(raw: unknown): string | null {
  const typed = typeof raw === "string" ? raw.trim() : "";
  if (typed === "") return null;
  const asTyped = sanitizeShortcutUrl(typed);
  if (asTyped !== null) return asTyped;
  // Only "host", "host:port" and "host[:port]/path?query#frag" are salvageable.
  if (!/^[^\s/:?#]+(?::\d+)?(?:[/?#].*)?$/.test(typed)) return null;
  return sanitizeShortcutUrl(`https://${typed}`);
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

/**
 * How a mutation reaches the single owner. Production is
 * browser.runtime.sendMessage; tests wire the REAL owner behind a mocked
 * runtime. `supported: false` means the messaging API is absent, which is an
 * explicit failure — never a silent no-op.
 */
export interface HomeMutationTransport {
  supported?: boolean;
  send(request: ShortcutMutateRequest): Promise<unknown>;
}

/** Production transport: browser.runtime.sendMessage to the background owner. */
export function runtimeMutationTransport(): HomeMutationTransport {
  const rt = (globalThis as {
    browser?: { runtime?: { sendMessage?(msg: unknown): Promise<unknown> } };
  }).browser?.runtime;
  const send = rt && typeof rt.sendMessage === "function" ? rt.sendMessage.bind(rt) : null;
  return {
    supported: send !== null,
    async send(request: ShortcutMutateRequest): Promise<unknown> {
      if (!send) throw new Error("browser.runtime.sendMessage is unavailable");
      return send(request);
    }
  };
}

/**
 * The outcome of one mutation. UNKNOWN-COMMIT is a first-class result, not a
 * boolean: "we could not establish whether this persisted" is materially
 * different from both success and refusal, and collapsing it into either one is
 * what OB6-06 is about.
 */
export type CommitOutcome =
  | { status: "applied" }
  | { status: "rejected"; error: ShortcutError }
  | { status: "unknown-commit"; reason: string };

function messageFor(error: ShortcutError): string {
  switch (error) {
    case "invalid-url": return "Enter a valid website address (http:// or https:// only).";
    case "too-many-shortcuts": return "You have reached the maximum number of shortcuts.";
    case "not-found": return "That shortcut no longer exists.";
    case "unsupported": return "Shortcut storage is unavailable; your change was not saved.";
    case "unreadable": return "Could not read saved shortcuts; your change was not saved (editing disabled).";
    case "write-failed": return "Could not save your shortcuts. Your change was not saved.";
    case "bad-request": return "That change could not be applied.";
  }
}

/**
 * The home controller. Owns the in-memory list and the rendering, reads the
 * persisted document directly, and routes every mutation to the background
 * owner. Exposed methods let tests drive add/edit/reorder/delete without
 * synthesizing DOM events, while render() builds the real tiles.
 */
export class HomeController {
  private list: Shortcut[] = [];
  /** False until a successful load; blocks mutations after unreadable/unsupported
   * storage so we never overwrite an UNKNOWN saved record (T5-05a). */
  private mutationsAllowed = false;
  /** Why mutations are disabled, so the guard surfaces the right message. */
  private disableReason: "unreadable" | "unsupported" | null = "unreadable";
  private unsubscribe: (() => void) | null = null;
  private readonly opIdGen: () => string;

  constructor(
    private readonly doc: Document,
    private readonly els: HomeElements,
    private readonly store: HomeStorageAdapter,
    private readonly cb: HomeCallbacks,
    private readonly transport: HomeMutationTransport = runtimeMutationTransport(),
    opIdGen: () => string = makeIdGen()
  ) {
    this.opIdGen = opIdGen;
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
    // Live-refresh when the owner writes (T5-05b).
    if (this.store.subscribe && this.unsubscribe === null) {
      this.unsubscribe = this.store.subscribe(SHORTCUT_STORAGE_KEY, () => { void this.refresh(); });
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
   * Send one operation to the single serialized owner and report exactly what
   * happened. The op id is stable across both send attempts, so the owner's
   * journal turns a retry into a no-op that reports the committed result.
   */
  private async commit(op: ShortcutOp): Promise<CommitOutcome> {
    if (!this.mutationsAllowed) {
      this.setError(messageFor(this.disableReason === "unsupported" ? "unsupported" : "unreadable"));
      return { status: "rejected", error: this.disableReason === "unsupported" ? "unsupported" : "unreadable" };
    }
    if (this.transport.supported === false) {
      this.setError(messageFor("unsupported"));
      return { status: "rejected", error: "unsupported" };
    }
    const opId = this.opIdGen();
    for (let attempt = 0; attempt < MAX_SEND_ATTEMPTS; attempt++) {
      const request: ShortcutMutateRequest = { type: SHORTCUT_MUTATE, opId, op };
      let answer: unknown;
      try {
        answer = await this.transport.send(request);
      } catch {
        answer = undefined;
      }
      const resp = parseMutateResponse(answer, opId);
      if (resp) return this.adopt(resp);
      // We did not get the owner's answer (messaging failed, or another
      // background listener won Promise.race). The persisted journal decides.
      const confirmed = await this.confirm(opId);
      if (confirmed === "applied") {
        this.setError("");
        return { status: "applied" };
      }
      if (confirmed === "unreadable") return this.unknownCommit(
        "the confirming read failed; whether the change persisted is unknown");
      // "absent": the op has not landed — retry with the SAME op id.
    }
    return this.unknownCommit(
      "the change was sent but no result could be confirmed; reload to see the current shortcuts");
  }

  /** Look for `opId` in the persisted journal. Each attempt costs one storage
   * round-trip, which is also the time the owner needs to land its write. */
  private async confirm(opId: string): Promise<"applied" | "absent" | "unreadable"> {
    for (let i = 0; i < MAX_CONFIRM_READS; i++) {
      const res = await loadDoc(this.store);
      if (res.status !== "ok") return "unreadable";
      if (res.doc.ops.some((o) => o.opId === opId)) {
        this.list = res.doc.shortcuts;
        this.render();
        return "applied";
      }
    }
    return "absent";
  }

  private unknownCommit(reason: string): CommitOutcome {
    this.setError(`Your change may or may not have been saved (${reason}).`);
    return { status: "unknown-commit", reason };
  }

  private adopt(resp: ShortcutMutateResponse): CommitOutcome {
    if (resp.status === "applied") {
      this.list = resp.shortcuts;
      this.setError("");
      this.render();
      return { status: "applied" };
    }
    if (resp.status === "rejected") {
      if (resp.error === "unreadable" || resp.error === "unsupported") {
        this.mutationsAllowed = false;
        this.disableReason = resp.error;
      }
      // Adopt whatever the owner read, so the view reflects reality.
      if (resp.shortcuts) this.list = resp.shortcuts;
      this.setError(messageFor(resp.error));
      this.render();
      return { status: "rejected", error: resp.error };
    }
    return this.unknownCommit(resp.reason);
  }

  /** Add a tile. The typed address is normalized (a bare host or host:port gets
   * https:// once); validation itself stays in the shared sanitizer. */
  async add(title: string, url: string): Promise<CommitOutcome> {
    const candidate = normalizeTypedUrl(url);
    return this.commit({ kind: "add", title, url: candidate ?? String(url).trim() });
  }

  async rename(id: string, title: string): Promise<CommitOutcome> {
    return this.commit({ kind: "rename", id, title });
  }

  async remove(id: string): Promise<CommitOutcome> {
    return this.commit({ kind: "remove", id });
  }

  async reorder(id: string, newIndex: number): Promise<CommitOutcome> {
    return this.commit({ kind: "reorder", id, index: newIndex });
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

  /** Wire the add form to add(). The form is cleared ONLY on a confirmed
   * commit — a refusal AND an unknown commit both keep the user's input, so a
   * change we cannot prove was saved never looks like one that was (T5-05d). */
  wire(): void {
    const submit = (): void => {
      void this.add(this.els.titleInput.value, this.els.urlInput.value).then((outcome) => {
        if (outcome.status === "applied") {
          this.els.titleInput.value = "";
          this.els.urlInput.value = "";
        }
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
