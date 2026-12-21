// SPDX-License-Identifier: MPL-2.0
// Test harness for driving the REAL page controllers (src/settings.ts,
// src/sidebar.ts) at their production entry point: the `DOMContentLoaded`
// listener each module registers on `document` at import time. The harness
// installs a minimal fake `document` (elements taken from the shipped HTML's
// ids, so a renamed/missing element is caught) and a fake `browser` namespace
// (storage.local, storage.onChanged, permissions, runtime.getManifest) whose
// manifest is the real manifest.json. Every call is logged so tests can assert
// what the page did (or, more importantly, did NOT do).
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { createOwner, type Owner } from "../src/owner.js";
import { classifyEndpoint, identityOf, inferenceLocality } from "../src/registry.js";

export type Listener = (ev?: unknown) => void;

export class FakeEl {
  value = "";
  checked = false;
  textContent = "";
  hidden = false;
  private readonly listeners = new Map<string, Set<Listener>>();
  private readonly attrs = new Map<string, string>();
  /** Set by FakeDocument so focus() can move document.activeElement. */
  owner: { activeElement: FakeEl | null; ancestors?: (id: string) => string[] } | null = null;
  constructor(public readonly id: string) {}
  setAttribute(name: string, value: string): void {
    this.attrs.set(name, value);
  }
  getAttribute(name: string): string | null {
    return this.attrs.get(name) ?? null;
  }
  focus(): void {
    if (this.owner) this.owner.activeElement = this;
  }
  /** Element.append(string): adds a text node; existing text is left in place. */
  append(text: string): void {
    this.textContent += text;
    this.appended.push(text);
  }
  /** Every piece passed to append(), in order (what a live region is told is new). */
  readonly appended: string[] = [];
  /** Node.contains(), from the nesting of the shipped HTML (ids only). */
  contains(other: FakeEl | null): boolean {
    if (!other) return false;
    if (other === this) return true;
    return this.owner?.ancestors?.(other.id).includes(this.id) ?? false;
  }
  /** Dispatch a keydown; returns true if a listener called preventDefault(). */
  keydown(key: string, shiftKey = false): boolean {
    let prevented = false;
    const ev = { type: "keydown", key, shiftKey, target: this, preventDefault: () => { prevented = true; } };
    for (const cb of [...(this.listeners.get("keydown") ?? [])]) cb(ev);
    return prevented;
  }
  addEventListener(type: string, cb: Listener): void {
    if (!this.listeners.has(type)) this.listeners.set(type, new Set());
    this.listeners.get(type)!.add(cb);
  }
  removeEventListener(type: string, cb: Listener): void {
    this.listeners.get(type)?.delete(cb);
  }
  dispatch(type: string): void {
    for (const cb of [...(this.listeners.get(type) ?? [])]) cb({ type, target: this });
  }
  click(): void {
    this.dispatch("click");
  }
  listenerCount(type: string): number {
    return this.listeners.get(type)?.size ?? 0;
  }
}

/** Let the controller's promise chains settle. */
export async function flush(rounds = 8): Promise<void> {
  for (let i = 0; i < rounds; i++) await new Promise<void>((r) => setImmediate(r));
}

export class FakeDocument {
  /** The focused element (null stands for <body>: focus was dropped). */
  activeElement: FakeEl | null = null;
  private els = new Map<string, FakeEl>();
  private readonly listeners = new Map<string, Set<Listener>>();
  constructor(private readonly ids: string[]) {
    this.reset();
  }
  /** Fresh elements (a "new page"); DOMContentLoaded listeners are kept. */
  reset(): void {
    this.els = new Map(this.ids.map((id) => [id, new FakeEl(id)]));
    for (const el of this.els.values()) el.owner = this;
    this.activeElement = null;
  }
  getElementById(id: string): FakeEl | null {
    return this.els.get(id) ?? null;
  }
  /** Ids of the elements that contain #id in the shipped page (set by the opener). */
  nesting = new Map<string, string[]>();
  ancestors(id: string): string[] {
    return this.nesting.get(id) ?? [];
  }
  addEventListener(type: string, cb: Listener): void {
    if (!this.listeners.has(type)) this.listeners.set(type, new Set());
    this.listeners.get(type)!.add(cb);
  }
  el(id: string): FakeEl {
    const e = this.els.get(id);
    if (!e) throw new Error(`fake document has no element #${id} (missing from the shipped HTML?)`);
    return e;
  }
  has(id: string): boolean {
    return this.els.has(id);
  }
  /** Fire DOMContentLoaded -> the controller's init(); wait for it to settle. */
  async load(): Promise<void> {
    for (const cb of [...(this.listeners.get("DOMContentLoaded") ?? [])]) cb({ type: "DOMContentLoaded" });
    await flush();
  }
}

export function readPkgFile(rel: string): string {
  return readFileSync(fileURLToPath(new URL(`../${rel}`, import.meta.url)), "utf8");
}

/**
 * For every id in a shipped page, the ids of the elements it is nested in
 * (outermost first). A small tag scanner, enough for the extension's own pages.
 */
export function nestingFromHtml(rel: string): Map<string, string[]> {
  const html = readPkgFile(rel).replace(/<!--[\s\S]*?-->/g, "");
  const VOID = new Set(["meta", "link", "input", "br", "hr", "img"]);
  const out = new Map<string, string[]>();
  const stack: Array<string | null> = [];
  for (const m of html.matchAll(/<(\/?)([a-zA-Z0-9]+)\b([^>]*)>/g)) {
    const tag = m[2]!.toLowerCase();
    if (m[1]) {
      stack.pop();
      continue;
    }
    const id = /\sid="([^"]+)"/.exec(m[3] ?? "")?.[1] ?? null;
    if (id) out.set(id, stack.filter((x): x is string => x !== null));
    if (!VOID.has(tag) && !(m[3] ?? "").endsWith("/")) stack.push(id);
  }
  return out;
}

/** Every id="..." in a shipped page, in document order. */
export function idsFromHtml(rel: string): string[] {
  const html = readPkgFile(rel);
  return [...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]);
}

export function readManifest(): Record<string, unknown> {
  return JSON.parse(readPkgFile("manifest.json")) as Record<string, unknown>;
}

export interface FakeBrowserOptions {
  /** UI locale for browser.i18n (default "en"). Messages come from the SHIPPED _locales files. */
  locale?: string;
  /** Initial storage.local contents. */
  stored?: Record<string, unknown>;
  /** Initially granted optional origins. */
  granted?: string[];
  /** When false, permissions.request resolves without adding a grant (an ALREADY-granted result delivered late). */
  requestAddsGrant?: boolean;
  /** What permissions.request resolves to (default true). */
  requestResult?: boolean | (() => boolean | Promise<boolean>);
  /** Make storage.local.set reject with this error. */
  failSet?: Error;
  /** Make storage.local.get reject with this error. */
  failGet?: Error;
  /** Initial storage.session contents (memory-only area). */
  session?: Record<string, unknown>;
  /** Simulate a browser WITHOUT storage.session. */
  noSessionStorage?: boolean;
  /** Make storage.session.set reject with this error. */
  failSessionSet?: Error;
  /** permissions.* faults active from the start (page open included). */
  faults?: PermissionFaults;
  /** Manifest returned by runtime.getManifest (default: the real one). */
  manifest?: unknown;
  /**
   * Called before every storage operation; may await (to HOLD the operation) or
   * throw (to FAIL it). Mutable later through FakeBrowser.hooks.
   */
  storageHook?: StorageHook;
}

export interface StorageOp {
  area: "local" | "session";
  op: "get" | "set" | "remove";
  keys: string[];
}
/**
 * A hook may await (HOLD the operation), throw (FAIL it) or, for a `get`, return
 * a record that REPLACES the answer (a read that was logically issued earlier
 * and is delivered late).
 */
export type StorageHook = (op: StorageOp) => void | Record<string, unknown> | Promise<void | Record<string, unknown>>;

/** Fault injection for permissions.* (mutable at any point in a test). */
export interface PermissionFaults {
  /** remove() resolves false and removes nothing. */
  removeReturnsFalse?: boolean;
  /** remove() rejects with this error and removes nothing. */
  removeThrows?: Error;
  /** Origins remove() silently refuses to drop (resolves false for a call that includes them). */
  stickyOrigins?: Set<string>;
  /** getAll() rejects with this error. */
  getAllThrows?: Error;
  /** getAll() rejects only after this many successful calls (counts down). */
  getAllThrowsAfter?: number;
}

export interface FakeBrowser {
  /** Contents of storage.session. */
  session: Record<string, unknown>;
  setFailSessionSet(err: Error | undefined): void;
  faults: PermissionFaults;
  data: Record<string, unknown>;
  granted: Set<string>;
  log: string[];
  /** Arguments of every permissions.request call. */
  requests: string[][];
  /** Arguments of every permissions.remove call. */
  removals: string[][];
  changedListeners: Array<(changes: unknown, area: string) => void>;
  /** Fire storage.onChanged as Firefox would after an external write. */
  fireChanged(area?: string): Promise<void>;
  setFailSet(err: Error | undefined): void;
  /** Install/clear the storage hook (hold or fail an operation). */
  setStorageHook(h: StorageHook | undefined): void;
  /** Install/clear a hook that runs before the owner receives each command (to HOLD a message). */
  setMessageHook(h: ((msg: { cmd: string }) => void | Promise<void>) | undefined): void;
  /** Every command sent to the owner, in arrival order. */
  messages: Array<{ cmd: string }>;
  readonly owner: Owner;
  restartOwner(): void;
  setRequestResult(r: FakeBrowserOptions["requestResult"]): void;
}

/**
 * browser.i18n.getMessage as Firefox implements it, over the SHIPPED catalogs:
 * the requested locale first, then default_locale ("en"), else "" (the caller
 * `t()` then shows the key). Substitutions fill $1..$9 inside each placeholder's
 * `content`, and `$NAME$` in the message is replaced by that content
 * (case-insensitive); `$$` is a literal dollar.
 */
export function makeGetMessage(locale: string, extraCatalogs?: Record<string, Record<string, unknown>>) {
  type Entry = { message: string; placeholders?: Record<string, { content: string }> };
  const load = (loc: string): Record<string, Entry> =>
    (extraCatalogs?.[loc] as Record<string, Entry> | undefined) ??
    (JSON.parse(readPkgFile(`_locales/${loc}/messages.json`)) as Record<string, Entry>);
  const primary = load(locale);
  const fallback = locale === "en" ? primary : load("en");
  return (key: string, subs?: string | string[]): string => {
    const entry = primary[key] ?? fallback[key];
    if (!entry) return "";
    const list = subs === undefined ? [] : Array.isArray(subs) ? subs : [subs];
    const ph = new Map(
      Object.entries(entry.placeholders ?? {}).map(([n, v]) => [
        n.toLowerCase(),
        v.content.replace(/\$([1-9])/g, (_m, d: string) => list[Number(d) - 1] ?? "")
      ])
    );
    return entry.message.replace(/\$\$|\$([A-Za-z0-9_@]+)\$/g, (m, name?: string) =>
      m === "$$" ? "$" : ph.get((name ?? "").toLowerCase()) ?? m
    );
  };
}

/** Install `globalThis.browser`; returns handles for assertions. */
export function installFakeBrowser(opts: FakeBrowserOptions = {}): FakeBrowser {
  const data: Record<string, unknown> = { ...(opts.stored ?? {}) };
  const granted = new Set<string>(opts.granted ?? []);
  const log: string[] = [];
  const requests: string[][] = [];
  const removals: string[][] = [];
  const changedListeners: Array<(changes: unknown, area: string) => void> = [];
  let failSet = opts.failSet;
  const manifest = opts.manifest ?? readManifest();

  const session: Record<string, unknown> = { ...(opts.session ?? {}) };
  let failSessionSet = opts.failSessionSet;
  const faults: PermissionFaults = { ...(opts.faults ?? {}) };
  let storageHook = opts.storageHook;
  let requestResult = opts.requestResult;
  let messageHook: ((msg: { cmd: string }) => void | Promise<void>) | undefined;
  const messages: Array<{ cmd: string }> = [];
  let owner = createOwner();
  const hook = async (area: "local" | "session", op: "get" | "set" | "remove", keys: string[]): Promise<Record<string, unknown> | undefined> => {
    if (!storageHook) return undefined;
    const r = await storageHook({ area, op, keys });
    return r && typeof r === "object" ? r : undefined;
  };
  const keysOf = (k: unknown): string[] =>
    k === null || k === undefined ? [] : Array.isArray(k) ? (k as string[]) : typeof k === "string" ? [k] : Object.keys(k as object);
  const pick = (store: Record<string, unknown>, k: unknown): Record<string, unknown> => {
    if (k === null || k === undefined) return { ...store };
    const out: Record<string, unknown> = {};
    for (const key of keysOf(k)) if (key in store) out[key] = store[key];
    return out;
  };
  const fb: FakeBrowser = {
    messages,
    get owner() {
      return owner;
    },
    /** Simulate the background page being unloaded and restarted: all in-memory owner state is lost. */
    restartOwner() {
      owner = createOwner();
    },
    setRequestResult(r) {
      requestResult = r;
    },
    setStorageHook(h) {
      storageHook = h;
    },
    setMessageHook(h) {
      messageHook = h;
    },
    session,
    setFailSessionSet(err) {
      failSessionSet = err;
    },
    faults,
    data,
    granted,
    log,
    requests,
    removals,
    changedListeners,
    async fireChanged(area = "local") {
      for (const cb of [...changedListeners]) cb({}, area);
      await flush();
    },
    setFailSet(err) {
      failSet = err;
    }
  };

  const browser = {
    storage: {
      local: {
        async get(key: unknown) {
          const ks = keysOf(key);
          log.push(`storage.get:${key === null ? "*" : ks.join(",")}`);
          const replaced = await hook("local", "get", ks);
          if (opts.failGet) throw opts.failGet;
          if (replaced) return structuredClone(replaced);
          // A snapshot taken when the read is ANSWERED (after any hold).
          return structuredClone(pick(data, key));
        },
        async set(obj: Record<string, unknown>) {
          log.push(`storage.set:${Object.keys(obj).join(",")}`);
          await hook("local", "set", Object.keys(obj));
          if (failSet) throw failSet;
          Object.assign(data, structuredClone(obj));
          // Firefox fires onChanged for every context, including the writer.
          for (const cb of [...changedListeners]) cb(obj, "local");
        },
        async remove(key: string | string[]) {
          const ks = keysOf(key);
          log.push(`storage.remove:${ks.join(",")}`);
          await hook("local", "remove", ks);
          for (const k of ks) delete data[k];
          for (const cb of [...changedListeners]) cb({}, "local");
        }
      },
      ...(opts.noSessionStorage
        ? {}
        : {
            session: {
              async get(key: unknown) {
                const ks = keysOf(key);
                log.push(`storage.session.get:${key === null ? "*" : ks.join(",")}`);
                const replaced = await hook("session", "get", ks);
                if (replaced) return structuredClone(replaced);
                return structuredClone(pick(session, key));
              },
              async set(obj: Record<string, unknown>) {
                log.push(`storage.session.set:${Object.keys(obj).join(",")}`);
                await hook("session", "set", Object.keys(obj));
                if (failSessionSet) throw failSessionSet;
                Object.assign(session, structuredClone(obj));
                for (const cb of [...changedListeners]) cb(obj, "session");
              },
              async remove(key: string | string[]) {
                const ks = keysOf(key);
                log.push(`storage.session.remove:${ks.join(",")}`);
                await hook("session", "remove", ks);
                for (const k of ks) delete session[k];
                for (const cb of [...changedListeners]) cb({}, "session");
              }
            }
          }),
      onChanged: {
        addListener(cb: (changes: unknown, area: string) => void) {
          changedListeners.push(cb);
        }
      }
    },
    permissions: {
      async request(p: { origins?: string[] }) {
        const o = [...(p.origins ?? [])];
        requests.push(o);
        log.push(`permissions.request:${o.join(",")}`);
        const r = requestResult;
        const ok = typeof r === "function" ? await r() : r ?? true;
        if (ok && opts.requestAddsGrant !== false) for (const x of o) granted.add(x);
        return ok;
      },
      async contains(p: { origins?: string[] }) {
        return (p.origins ?? []).every((o) => granted.has(o));
      },
      async remove(p: { origins?: string[] }) {
        const o = [...(p.origins ?? [])];
        removals.push(o);
        log.push(`permissions.remove:${o.join(",")}`);
        if (faults.removeThrows) throw faults.removeThrows;
        if (faults.removeReturnsFalse) return false;
        let all = true;
        for (const x of o) {
          if (faults.stickyOrigins?.has(x)) all = false;
          else granted.delete(x);
        }
        return all;
      },
      async getAll() {
        if (faults.getAllThrows) throw faults.getAllThrows;
        if (faults.getAllThrowsAfter !== undefined) {
          if (faults.getAllThrowsAfter <= 0) throw new Error("getAll unavailable");
          faults.getAllThrowsAfter--;
        }
        return { origins: [...granted], permissions: ["storage"] };
      }
    },
    i18n: {
      getMessage: makeGetMessage(opts.locale ?? "en"),
      getUILanguage: () => opts.locale ?? "en"
    },
    runtime: {
      id: "ai-sidebar@openbook.browser",
      /** Routed to the REAL owner (src/owner.ts), as the background page would receive it. */
      async sendMessage(msg: { cmd: string }) {
        messages.push(msg);
        if (messageHook) await messageHook(msg);
        return owner.handle(msg, { id: "ai-sidebar@openbook.browser" });
      },
      getManifest() {
        return manifest;
      },
      async openOptionsPage() {
        log.push("runtime.openOptionsPage");
      }
    }
  };
  (globalThis as unknown as { browser: unknown }).browser = browser;
  return fb;
}

/** A fetch that must never be reached; records any attempt. */
export function throwingFetch(): { fetch: typeof fetch; hits: () => number } {
  let n = 0;
  const f = (() => {
    n++;
    throw new Error("fetch must never be reached");
  }) as unknown as typeof fetch;
  return { fetch: f, hits: () => n };
}

/**
 * A response body that carries NO text and ends the way the provider behind
 * `url` really ends a stream: its terminal signal (`"done": true` for Ollama's
 * /api/chat, `data: [DONE]` for an OpenAI-compatible endpoint). For tests that
 * only care about the REQUEST: a body that merely stops would be reported,
 * correctly, as an interrupted response.
 */
export function terminatedBody(url: string): unknown {
  const marker = url.endsWith("/api/chat") ? '{"done":true}\n' : "data: [DONE]\n\n";
  let sent = false;
  return {
    getReader: () => ({
      read: async () => {
        if (sent) return { value: undefined, done: true };
        sent = true;
        return { value: new TextEncoder().encode(marker), done: false };
      },
      cancel: async () => undefined,
      releaseLock: () => undefined
    })
  };
}

/**
 * A streaming fake fetch whose body reader blocks until the test releases it.
 * Captures the RequestInit the provider passed (signal, redirect, ...) and
 * rejects the pending read with an AbortError when the signal aborts — the
 * behaviour of a real fetch.
 */
export interface StreamFetch {
  fetch: typeof fetch;
  calls: Array<{ url: string; init: RequestInit }>;
  /** Push a chunk to the pending/next read. */
  push(chunk: string): void;
  /** End the body cleanly (EOF). Says nothing about the provider being done. */
  end(): void;
  /** Fail the pending/next read, as a dropped connection does. */
  fail(err: unknown): void;
  cancelled: () => number;
}
export function streamingFetch(): StreamFetch {
  const calls: Array<{ url: string; init: RequestInit }> = [];
  const enc = new TextEncoder();
  let cancelled = 0;
  type Item = { value?: Uint8Array; done: boolean; error?: unknown };
  const queue: Item[] = [];
  let waiter: ((r: { value?: Uint8Array; done: boolean }) => void) | null = null;
  let rejecter: ((e: unknown) => void) | null = null;
  const deliver = (item: Item) => {
    if (waiter) {
      const w = waiter;
      const r = rejecter;
      waiter = null;
      rejecter = null;
      if ("error" in item) r?.(item.error);
      else w(item);
    } else queue.push(item);
  };
  const f = (async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    const signal = init.signal as AbortSignal | undefined;
    const abortErr = () => Object.assign(new Error("The operation was aborted."), { name: "AbortError" });
    if (signal?.aborted) throw abortErr();
    signal?.addEventListener("abort", () => {
      if (rejecter) {
        const r = rejecter;
        rejecter = null;
        waiter = null;
        r(abortErr());
      }
    });
    const body = {
      getReader() {
        return {
          read(): Promise<{ value?: Uint8Array; done: boolean }> {
            if (signal?.aborted) return Promise.reject(abortErr());
            if (queue.length > 0) {
              const item = queue.shift()!;
              return "error" in item ? Promise.reject(item.error) : Promise.resolve(item);
            }
            return new Promise((resolve, reject) => {
              waiter = resolve;
              rejecter = reject;
            });
          },
          cancel(): Promise<void> {
            cancelled++;
            return Promise.resolve();
          },
          releaseLock(): void {
            /* no-op */
          }
        };
      }
    };
    return { ok: true, status: 200, body } as unknown as Response;
  }) as unknown as typeof fetch;
  return {
    fetch: f,
    calls,
    push: (chunk) => deliver({ value: enc.encode(chunk), done: false }),
    end: () => deliver({ value: undefined, done: true }),
    fail: (err) => deliver({ done: false, error: err }),
    cancelled: () => cancelled
  };
}

// --- page drivers -----------------------------------------------------------
// The controllers register their `DOMContentLoaded` listener on `document` at
// MODULE IMPORT time, and an ES module is imported once per process. So a test
// file must keep ONE FakeDocument for the whole process and `reset()` it (fresh
// elements, listeners kept) to simulate reopening the page. These helpers make
// that the only way to drive a page, so a test can never silently exercise a
// document the controller never bound to.

let settingsDoc: FakeDocument | null = null;
let sidebarDoc: FakeDocument | null = null;

/** Open (or reopen) the REAL settings page controller against a fresh DOM. */
export async function openSettingsPage(
  opts: FakeBrowserOptions = {}
): Promise<{ doc: FakeDocument; fb: FakeBrowser }> {
  if (!settingsDoc) settingsDoc = new FakeDocument(idsFromHtml("settings.html"));
  else settingsDoc.reset();
  (globalThis as unknown as { document: unknown }).document = settingsDoc;
  const fb = installFakeBrowser(opts);
  await import("../src/settings.js");
  await settingsDoc.load();
  return { doc: settingsDoc, fb };
}

/** Open (or reopen) the REAL sidebar controller against a fresh DOM. */
export async function openSidebarPage(
  opts: FakeBrowserOptions & { fetch?: typeof fetch } = {}
): Promise<{ doc: FakeDocument; fb: FakeBrowser }> {
  if (opts.fetch) (globalThis as unknown as { fetch: typeof fetch }).fetch = opts.fetch;
  installNavigator();
  if (!sidebarDoc) {
    sidebarDoc = new FakeDocument(idsFromHtml("sidebar.html"));
    sidebarDoc.nesting = nestingFromHtml("sidebar.html");
  }
  else sidebarDoc.reset();
  (globalThis as unknown as { document: unknown }).document = sidebarDoc;
  const fb = installFakeBrowser(opts);
  await import("../src/sidebar.js");
  await sidebarDoc.load();
  return { doc: sidebarDoc, fb };
}

function installNavigator(): void {
  // globalThis.navigator is a getter-only accessor in Node, so assignment throws.
  Object.defineProperty(globalThis, "navigator", {
    value: { clipboard: { writeText: async () => undefined } },
    configurable: true,
    writable: true
  });
}

// --- additional INDEPENDENT contexts ------------------------------------------
// A second settings window / sidebar panel is a second controller over its own
// document, talking to the SAME browser (storage, permissions, owner). These
// run the production factories (createSettingsPage / createSidebarPage); only
// the document differs.

/** Open another settings window against the CURRENT fake browser (no new browser is installed). */
export async function newSettingsContext(): Promise<{ doc: FakeDocument }> {
  if (!(globalThis as { document?: unknown }).document) {
    (globalThis as unknown as { document: unknown }).document = new FakeDocument([]);
  }
  const mod = await import("../src/settings.js");
  const doc = new FakeDocument(idsFromHtml("settings.html"));
  await mod.createSettingsPage(doc as unknown as Document).init();
  await flush();
  return { doc };
}

/** Open another sidebar panel against the CURRENT fake browser. */
export async function newSidebarContext(
  opts: { fetch?: typeof fetch } = {}
): Promise<{ doc: FakeDocument }> {
  if (opts.fetch) (globalThis as unknown as { fetch: typeof fetch }).fetch = opts.fetch;
  installNavigator();
  if (!(globalThis as { document?: unknown }).document) {
    (globalThis as unknown as { document: unknown }).document = new FakeDocument([]);
  }
  const mod = await import("../src/sidebar.js");
  const doc = new FakeDocument(idsFromHtml("sidebar.html"));
  doc.nesting = nestingFromHtml("sidebar.html");
  await mod.createSidebarPage(doc as unknown as Document).init();
  await flush();
  return { doc };
}

/**
 * Settings with the acknowledgement a user gives in the settings page for THIS
 * endpoint and model: bound to the endpoint identity and the locality that is
 * disclosed for it (what the owner derives when it commits a Save).
 */
export function consented<T extends { provider: { id: string; model: string; baseUrl?: string } | null; acknowledgedEgress: boolean }>(s: T): T & {
  acknowledgedIdentity?: string;
  acknowledgedLocality?: "cloud" | "unknown";
} {
  const out = { ...s, acknowledgedEgress: true } as T & { acknowledgedIdentity?: string; acknowledgedLocality?: "cloud" | "unknown" };
  const p = s.provider;
  if (p) {
    const id = identityOf(p.id, p.baseUrl);
    if (id !== null) out.acknowledgedIdentity = id;
    out.acknowledgedLocality = inferenceLocality(p.id, p.model);
  }
  return out;
}

// --- schema-3 fixtures ---------------------------------------------------------

/** An immutable credential record as the owner stages it. */
export function credRecord(rev: number, baseUrl: string, key: string, providerId = "byok"): { v: 1; rev: number; identity: string; key: string } {
  return { v: 1, rev, identity: identityOf(providerId, baseUrl) ?? "unparseable", key };
}

/** A committed schema-3 configuration record (never holds a key; references credRev). */
export function configRecord(o: {
  rev: number;
  credRev?: number;
  baseUrl: string;
  model?: string;
  enabled?: boolean;
  keyStorage?: "session" | "remember";
  providerId?: "byok" | "ollama";
  ack?: boolean;
}): Record<string, unknown> {
  const providerId = o.providerId ?? "byok";
  const model = o.model ?? "gpt-4o-mini";
  const rec: Record<string, unknown> = {
    v: 3,
    rev: o.rev,
    enabled: o.enabled ?? true,
    provider: { id: providerId, model, baseUrl: o.baseUrl },
    acknowledgedEgress: o.ack ?? true,
    keyStorage: o.keyStorage ?? "session",
    identity: identityOf(providerId, o.baseUrl)
  };
  if (o.ack ?? true) {
    const ep = classifyEndpoint(providerId, o.baseUrl);
    if (ep.ok) rec["acknowledgedOrigin"] = ep.origin;
    rec["acknowledgedIdentity"] = identityOf(providerId, o.baseUrl);
    rec["acknowledgedLocality"] = inferenceLocality(providerId, model);
  }
  if (o.credRev !== undefined) rec["credRev"] = o.credRev;
  return rec;
}

/**
 * The storage contents of a COMMITTED, consented, schema-3 configuration for
 * `provider`: the configuration record (consent bound to this endpoint and
 * locality, as the owner writes it) and, when the provider has a key, its
 * immutable credential record under the same revision (kept as "remember").
 * Use this to seed an already-active assistant; a pre-v3 record never counts as
 * consent (see legacy-consent.nodetest.ts).
 */
export function activeStore(
  provider: { id: "byok" | "ollama"; model: string; baseUrl: string; apiKey?: string },
  o: { enabled?: boolean; rev?: number } = {}
): Record<string, unknown> {
  const rev = o.rev ?? 1;
  const cfg = configRecord({
    rev,
    ...(provider.apiKey !== undefined ? { credRev: rev } : {}),
    baseUrl: provider.baseUrl,
    model: provider.model,
    enabled: o.enabled ?? true,
    providerId: provider.id,
    keyStorage: provider.apiKey !== undefined ? "remember" : "session"
  });
  const out: Record<string, unknown> = { assistantSettings: cfg, assistantRevision: rev };
  if (provider.apiKey !== undefined) out[`assistantCred.${rev}`] = credRecord(rev, provider.baseUrl, provider.apiKey, provider.id);
  return out;
}

/** Send a command to the REAL owner exactly as a page would. */
export function send(fb: FakeBrowser, cmd: Record<string, unknown>): Promise<import("../src/owner.js").OwnerReply> {
  return (globalThis as unknown as { browser: { runtime: { sendMessage: (m: unknown) => Promise<import("../src/owner.js").OwnerReply> } } }).browser.runtime.sendMessage(cmd);
}
