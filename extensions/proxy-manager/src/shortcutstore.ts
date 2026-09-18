// SPDX-License-Identifier: MPL-2.0
// OpenBook home shortcuts — persisted document schema + the SINGLE serialized
// mutation owner (OB6-06).
//
// This module has two halves:
//
//   1. SHARED (imported by both the background page and the home page): the
//      persisted document schema (HomeDoc), its migration/validation, the
//      browser.storage.local adapter, and the READ path (loadDoc). Reading is
//      safe from anywhere; only writing is owned.
//
//   2. OWNER (activates in the BACKGROUND page only): `ShortcutStore`, a
//      serialized mutation owner registered on browser.runtime.onMessage by a
//      second <script> tag in background.html. EVERY shortcut mutation in the
//      product goes through it.
//
// WHY AN OWNER (OB6-06). The previous design let each home/new-tab page write
// storage directly under a read-modify-compare-and-set loop. That is not a CAS:
// browser.storage.local has no conditional write, so two pages could read rev N,
// both write rev N+1, and both read back "rev N+1" and declare success — while
// only the second write survived. Two callers were told "saved" with one record
// missing. A compare-and-set cannot be synthesized on top of an unconditional
// key/value store; the only sound fix is to funnel all writes through ONE writer.
// The persistent background page is that writer, and it applies operations one at
// a time (`queue`), each onto a freshly-read base.
//
// OP IDS AND IDEMPOTENCE. Every mutation carries a stable `opId` chosen by the
// caller. The owner records applied op ids in the document's own `ops` journal,
// written in the SAME storage.set as the shortcuts, so data and journal can never
// disagree. Replaying an op id — a retry, or a replay after the background page
// restarted/crashed — finds the journal entry and returns the committed state
// instead of applying the operation twice.
//
// NO UNVERIFIED SUCCESS. After writing, the owner RE-READS and reports:
//   * applied        — the journal entry is present in the re-read document;
//   * rejected       — the operation was refused, or the write did not land;
//   * unknown-commit — the confirming read itself failed, so whether the write
//                      persisted is genuinely UNKNOWN. This is reported
//                      explicitly and is never collapsed into success.
//
// RUNTIME.ONMESSAGE COUPLING (honest note). Firefox dispatches runtime.onMessage
// to every listener in the page and resolves the sender's promise with
// `Promise.race` over the ones that answered (toolkit/components/extensions/
// ExtensionChild.sys.mjs, `MessageEvent.emit` in the pinned Firefox 156.0
// source). background.js registers its own listener that answers EVERY message
// from this extension — including ours, with {ok:false,error:"invalid-request"}
// — and it answers without awaiting I/O, so it usually wins that race. The owner
// therefore never relies on its response reaching the caller: the persisted
// journal is the source of truth, and home.ts confirms against it whenever the
// response it got is not one of ours. This module also stays SILENT (returns
// undefined) for messages that are not shortcut operations, so it never steals a
// popup reply from background.js.

import {
  type Shortcut,
  addShortcut,
  removeShortcut,
  renameShortcut,
  reorderShortcut,
  sanitizeShortcutUrl
} from "./shortcuts.js";

/** Current on-disk schema version for the home document. */
export const HOME_SCHEMA_VERSION = 1;
/** storage.local key holding the whole home document. */
export const SHORTCUT_STORAGE_KEY = "openbookHomeShortcuts";
/** How many applied op ids are retained for idempotent replay. */
export const MAX_JOURNAL_ENTRIES = 32;
const MAX_SHORTCUTS = 100;

/** One committed mutation, retained so a replayed op id is not applied twice. */
export interface HomeOpRecord {
  readonly opId: string;
  /** The document revision this op produced (diagnostics / ordering). */
  readonly rev: number;
}

/** Persisted document shape. Versioned so old profiles migrate forward, and
 * journalled so a retried or replayed op id is recognised as already applied. */
export interface HomeDoc {
  version: number;
  /** Monotonic write counter, advanced only by the owner. */
  rev: number;
  shortcuts: Shortcut[];
  /** Applied op ids, oldest first, capped at MAX_JOURNAL_ENTRIES. */
  ops: HomeOpRecord[];
}

/**
 * Injectable persistence. Production wraps browser.storage.local; tests pass a
 * fake. The adapter deals ONLY in raw values — validation/migration lives here.
 *
 * `get` MUST throw/reject to signal an unreadable store; returning `undefined`
 * means "no value stored" (a genuinely fresh profile), which is NOT an error.
 * A `supported` flag lets the production adapter report an ABSENT storage API
 * without pretending a write succeeded (T5-05c: no silent no-op). It is treated
 * as supported UNLESS explicitly `false`.
 */
export interface HomeStorageAdapter {
  /** Explicitly `false` when browser.storage.local is unavailable. */
  supported?: boolean;
  get(key: string): Promise<unknown>;
  set(key: string, value: unknown): Promise<void>;
  /** Optional cross-window change subscription. Returns an unsubscribe fn. */
  subscribe?(key: string, cb: () => void): () => void;
}

/** A stable id generator (crypto.randomUUID when available, else a counter). */
export function makeIdGen(): () => string {
  const c = (globalThis as { crypto?: { randomUUID?: () => string } }).crypto;
  if (c && typeof c.randomUUID === "function") return () => c.randomUUID!();
  let n = 0;
  return () => `sc-${Date.now()}-${++n}`;
}

function parseOps(raw: unknown): HomeOpRecord[] {
  if (!Array.isArray(raw)) return [];
  const out: HomeOpRecord[] = [];
  for (const item of raw) {
    if (!item || typeof item !== "object") continue;
    const rec = item as { opId?: unknown; rev?: unknown };
    if (typeof rec.opId !== "string" || rec.opId === "") continue;
    const rev = typeof rec.rev === "number" && Number.isFinite(rec.rev) ? Math.floor(rec.rev) : 0;
    out.push({ opId: rec.opId, rev });
  }
  return out.slice(-MAX_JOURNAL_ENTRIES);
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
  let ops: HomeOpRecord[] = [];
  if (Array.isArray(raw)) {
    // Legacy shape: a bare array of shortcuts (pre-versioning, pre-journal).
    rawList = raw;
  } else if (raw && typeof raw === "object" && Array.isArray((raw as { shortcuts?: unknown }).shortcuts)) {
    rawList = (raw as { shortcuts: unknown[] }).shortcuts;
    const r = (raw as { rev?: unknown }).rev;
    if (typeof r === "number" && Number.isFinite(r) && r >= 0) rev = Math.floor(r);
    ops = parseOps((raw as { ops?: unknown }).ops);
  } else {
    return { version: HOME_SCHEMA_VERSION, rev: 0, shortcuts: [], ops: [] };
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
  return { version: HOME_SCHEMA_VERSION, rev, shortcuts: clean, ops };
}

/** The three distinguishable outcomes of reading the store (T5-05a/c). */
export type LoadResult =
  | { status: "ok"; doc: HomeDoc }
  | { status: "unreadable"; error: unknown }
  | { status: "unsupported" };

/**
 * Load + migrate the shortcut document, distinguishing:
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
    raw = await store.get(SHORTCUT_STORAGE_KEY);
  } catch (error) {
    return { status: "unreadable", error };
  }
  return { status: "ok", doc: migrateHomeDoc(raw) };
}

// --- Message protocol -------------------------------------------------------

/** runtime.sendMessage envelope type for a shortcut mutation. */
export const SHORTCUT_MUTATE = "openbook.shortcuts.mutate";
/** runtime.sendMessage envelope type of the owner's answer. */
export const SHORTCUT_RESULT = "openbook.shortcuts.result";

export type ShortcutOp =
  | { kind: "add"; title: string; url: string }
  | { kind: "rename"; id: string; title: string }
  | { kind: "remove"; id: string }
  | { kind: "reorder"; id: string; index: number };

export interface ShortcutMutateRequest {
  type: typeof SHORTCUT_MUTATE;
  /** Stable across retries: the owner's journal makes a replay idempotent. */
  opId: string;
  op: ShortcutOp;
}

/** Every way a mutation can be refused. */
export type ShortcutError =
  | "invalid-url"
  | "too-many-shortcuts"
  | "not-found"
  | "unreadable"
  | "unsupported"
  | "write-failed"
  | "bad-request";

export type ShortcutMutateResponse =
  | { type: typeof SHORTCUT_RESULT; opId: string; status: "applied"; rev: number; shortcuts: Shortcut[] }
  | { type: typeof SHORTCUT_RESULT; opId: string; status: "rejected"; error: ShortcutError; shortcuts?: Shortcut[] }
  | { type: typeof SHORTCUT_RESULT; opId: string; status: "unknown-commit"; reason: string };

/** True when `m` is addressed to this owner (used to stay silent otherwise). */
export function isShortcutMutateMessage(m: unknown): m is { type: string; opId?: unknown; op?: unknown } {
  return !!m && typeof m === "object" && (m as { type?: unknown }).type === SHORTCUT_MUTATE;
}

/** Validate an owner ANSWER received over runtime messaging. Returns null for
 * anything that is not our answer to `opId` — including another background
 * listener's reply that won runtime.onMessage's Promise.race. */
export function parseMutateResponse(raw: unknown, opId: string): ShortcutMutateResponse | null {
  if (!raw || typeof raw !== "object") return null;
  const r = raw as { type?: unknown; opId?: unknown; status?: unknown };
  if (r.type !== SHORTCUT_RESULT || r.opId !== opId) return null;
  if (r.status === "applied" || r.status === "rejected" || r.status === "unknown-commit") {
    return raw as ShortcutMutateResponse;
  }
  return null;
}

function parseOp(raw: unknown): ShortcutOp | null {
  if (!raw || typeof raw !== "object") return null;
  const o = raw as { kind?: unknown; id?: unknown; title?: unknown; url?: unknown; index?: unknown };
  const str = (v: unknown): v is string => typeof v === "string";
  switch (o.kind) {
    case "add":
      return str(o.url) ? { kind: "add", title: str(o.title) ? o.title : "", url: o.url } : null;
    case "rename":
      return str(o.id) && o.id !== "" ? { kind: "rename", id: o.id, title: str(o.title) ? o.title : "" } : null;
    case "remove":
      return str(o.id) && o.id !== "" ? { kind: "remove", id: o.id } : null;
    case "reorder":
      return str(o.id) && o.id !== "" && typeof o.index === "number" && Number.isFinite(o.index)
        ? { kind: "reorder", id: o.id, index: Math.floor(o.index) }
        : null;
    default:
      return null;
  }
}

// --- The serialized mutation owner ------------------------------------------

type Applied = { ok: true; list: Shortcut[] } | { ok: false; error: ShortcutError };

function applyOp(list: readonly Shortcut[], op: ShortcutOp, idGen: () => string): Applied {
  switch (op.kind) {
    case "add": {
      const res = addShortcut(list, op.title, op.url, idGen);
      return res.ok
        ? { ok: true, list: res.list }
        : { ok: false, error: (res.error as "invalid-url" | "too-many-shortcuts") ?? "invalid-url" };
    }
    case "rename":
      return list.some((s) => s.id === op.id)
        ? { ok: true, list: renameShortcut(list, op.id, op.title) }
        : { ok: false, error: "not-found" };
    case "remove":
      return list.some((s) => s.id === op.id)
        ? { ok: true, list: removeShortcut(list, op.id) }
        : { ok: false, error: "not-found" };
    case "reorder":
      return list.some((s) => s.id === op.id)
        ? { ok: true, list: reorderShortcut(list, op.id, op.index) }
        : { ok: false, error: "not-found" };
  }
}

/**
 * The single writer. `handle` is what the background page's onMessage listener
 * calls; it returns undefined for messages that are not ours (so background.js
 * keeps answering the popup), and otherwise a promise resolving to exactly one
 * ShortcutMutateResponse. Operations run ONE AT A TIME through `queue`, each
 * against a freshly-read base, so there is no read-modify-write interleaving to
 * lose an entry.
 */
export class ShortcutStore {
  /** Serializes every mutation. Never rejects (failures become responses). */
  private queue: Promise<unknown> = Promise.resolve();
  private readonly idGen: () => string;

  constructor(
    private readonly store: HomeStorageAdapter,
    idGen: () => string = makeIdGen()
  ) {
    this.idGen = idGen;
  }

  /** onMessage entry point. Returns undefined for a message that is not a
   * shortcut mutation, so this listener never answers on another feature's
   * behalf. */
  handle(message: unknown): Promise<ShortcutMutateResponse> | undefined {
    if (!isShortcutMutateMessage(message)) return undefined;
    const run = this.queue.then(
      () => this.apply(message),
      () => this.apply(message)
    );
    // Keep the chain alive even if a handler throws unexpectedly.
    this.queue = run.catch(() => undefined);
    return run;
  }

  private async apply(message: { opId?: unknown; op?: unknown }): Promise<ShortcutMutateResponse> {
    const opId = typeof message.opId === "string" && message.opId !== "" ? message.opId : "";
    const op = parseOp(message.op);
    if (opId === "" || op === null) {
      return { type: SHORTCUT_RESULT, opId, status: "rejected", error: "bad-request" };
    }

    const read = await loadDoc(this.store);
    if (read.status !== "ok") {
      return {
        type: SHORTCUT_RESULT, opId, status: "rejected",
        error: read.status === "unsupported" ? "unsupported" : "unreadable"
      };
    }
    const base = read.doc;

    // Idempotent replay: this op id already committed (a retry, or a replay
    // after the background page restarted). Report the CURRENT committed state;
    // never apply the operation a second time.
    if (base.ops.some((o) => o.opId === opId)) {
      return { type: SHORTCUT_RESULT, opId, status: "applied", rev: base.rev, shortcuts: base.shortcuts };
    }

    const applied = applyOp(base.shortcuts, op, this.idGen);
    if (!applied.ok) {
      return { type: SHORTCUT_RESULT, opId, status: "rejected", error: applied.error, shortcuts: base.shortcuts };
    }

    const next: HomeDoc = {
      version: HOME_SCHEMA_VERSION,
      rev: base.rev + 1,
      shortcuts: applied.list,
      ops: [...base.ops, { opId, rev: base.rev + 1 }].slice(-MAX_JOURNAL_ENTRIES)
    };
    try {
      await this.store.set(SHORTCUT_STORAGE_KEY, next);
    } catch {
      // Fall through: the confirming read below decides, not the throw.
    }

    // Success is never assumed: re-read and look for our journal entry.
    const confirm = await loadDoc(this.store);
    if (confirm.status !== "ok") {
      return {
        type: SHORTCUT_RESULT, opId, status: "unknown-commit",
        reason: confirm.status === "unsupported"
          ? "storage became unavailable before the write could be confirmed"
          : "the confirming read failed; whether the change persisted is unknown"
      };
    }
    if (confirm.doc.ops.some((o) => o.opId === opId)) {
      return { type: SHORTCUT_RESULT, opId, status: "applied", rev: confirm.doc.rev, shortcuts: confirm.doc.shortcuts };
    }
    // The write threw, or it "succeeded" but an external writer clobbered the
    // document before our confirming read. Either way the change is NOT
    // persisted, and the caller must be told so rather than told "saved".
    return {
      type: SHORTCUT_RESULT, opId, status: "rejected",
      error: "write-failed", shortcuts: confirm.doc.shortcuts
    };
  }
}

/** Minimal runtime surface the owner needs (kept tiny so tests can mock it). */
export interface OwnerRuntime {
  id?: string;
  onMessage: { addListener(cb: (message: unknown, sender?: { id?: string }) => unknown): void };
}

/**
 * Register the owner on runtime.onMessage. Call ONCE, from the background page.
 * Messages whose sender is not this extension are ignored (returning undefined,
 * so background.js still answers them with its "forbidden" reply).
 */
export function registerShortcutStore(
  runtime: OwnerRuntime,
  store: HomeStorageAdapter,
  idGen?: () => string
): ShortcutStore {
  const owner = new ShortcutStore(store, idGen);
  runtime.onMessage.addListener((message: unknown, sender?: { id?: string }) => {
    if (typeof runtime.id === "string" && sender && typeof sender.id === "string" && sender.id !== runtime.id) {
      return undefined;
    }
    return owner.handle(message);
  });
  return owner;
}

/** Build a browser.storage.local-backed adapter (production).
 *
 * `supported` is false when browser.storage.local is absent — callers then
 * surface an explicit error instead of pretending a write succeeded (T5-05c).
 * `subscribe` bridges storage.onChanged so a change committed by the owner
 * refreshes an open home page (T5-05b). */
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

// --- Background-page activation ---------------------------------------------
// The owner must exist EXACTLY ONCE. background.html carries the marker element
// #shortcut-store-owner and loads this module in its own <script> tag; the home
// page imports the same module for the shared schema and read path and must NOT
// register a second owner, so activation is gated on that marker (the same
// pattern home.ts uses for #shortcut-grid).
if (typeof document !== "undefined" && document.getElementById("shortcut-store-owner")) {
  const rt = (globalThis as { browser?: { runtime?: OwnerRuntime } }).browser?.runtime;
  if (rt && rt.onMessage) registerShortcutStore(rt, browserStorageAdapter());
}
