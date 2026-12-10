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

export type Listener = (ev?: unknown) => void;

export class FakeEl {
  value = "";
  checked = false;
  textContent = "";
  hidden = false;
  private readonly listeners = new Map<string, Set<Listener>>();
  private readonly attrs = new Map<string, string>();
  /** Set by FakeDocument so focus() can move document.activeElement. */
  owner: { activeElement: FakeEl | null } | null = null;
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
}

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
  const fb: FakeBrowser = {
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
        async get(key: string) {
          log.push(`storage.get:${key}`);
          if (opts.failGet) throw opts.failGet;
          return { [key]: data[key] };
        },
        async set(obj: Record<string, unknown>) {
          log.push(`storage.set:${Object.keys(obj).join(",")}`);
          if (failSet) throw failSet;
          Object.assign(data, obj);
          // Firefox fires onChanged for every context, including the writer.
          for (const cb of [...changedListeners]) cb(obj, "local");
        },
        async remove(key: string) {
          log.push(`storage.remove:${key}`);
          delete data[key];
        }
      },
      ...(opts.noSessionStorage
        ? {}
        : {
            session: {
              async get(key: string) {
                log.push(`storage.session.get:${key}`);
                return key in session ? { [key]: session[key] } : {};
              },
              async set(obj: Record<string, unknown>) {
                log.push(`storage.session.set:${Object.keys(obj).join(",")}`);
                if (failSessionSet) throw failSessionSet;
                Object.assign(session, obj);
                for (const cb of [...changedListeners]) cb(obj, "session");
              },
              async remove(key: string) {
                log.push(`storage.session.remove:${key}`);
                delete session[key];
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
        const r = opts.requestResult;
        const ok = typeof r === "function" ? await r() : r ?? true;
        if (ok) for (const x of o) granted.add(x);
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
  if (!settingsDoc) {
    settingsDoc = new FakeDocument(idsFromHtml("settings.html"));
    (globalThis as unknown as { document: unknown }).document = settingsDoc;
  } else {
    settingsDoc.reset();
  }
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
  // globalThis.navigator is a getter-only accessor in Node, so assignment throws.
  Object.defineProperty(globalThis, "navigator", {
    value: { clipboard: { writeText: async () => undefined } },
    configurable: true,
    writable: true
  });
  if (!sidebarDoc) {
    sidebarDoc = new FakeDocument(idsFromHtml("sidebar.html"));
    (globalThis as unknown as { document: unknown }).document = sidebarDoc;
  } else {
    sidebarDoc.reset();
  }
  const fb = installFakeBrowser(opts);
  await import("../src/sidebar.js");
  await sidebarDoc.load();
  return { doc: sidebarDoc, fb };
}
