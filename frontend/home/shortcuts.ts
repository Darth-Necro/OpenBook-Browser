// SPDX-License-Identifier: MPL-2.0
// OpenBook local home — website-shortcut model (T2-19). PURE create/open/edit/
// reorder/delete + STRICT URL sanitization. Consumed by the local new-tab/home
// fork patch; kept framework-free so the security-critical rules are unit-tested
// without a browser. The UI renders titles as textContent (never HTML) and opens
// only sanitized http(s) URLs — no remote new-tab dependency, no favicon
// prefetch, no history mining (those are UI-side guarantees documented alongside
// the fork patch; this module never performs any network or storage I/O).

export interface Shortcut {
  readonly id: string;
  readonly title: string;
  readonly url: string; // always a sanitized http(s) URL
}

const MAX_TITLE = 100;
const MAX_SHORTCUTS = 100;

/** Strip control characters and cap length. The UI still renders via textContent
 * (this is defense-in-depth, not the primary XSS control). */
export function sanitizeTitle(raw: unknown): string {
  const s = typeof raw === "string" ? raw : "";
  // eslint-disable-next-line no-control-regex
  return s.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, MAX_TITLE);
}

/**
 * Return a sanitized http(s) URL string, or null if the input is not an
 * acceptable web address. Rejects javascript:, data:, file:, chrome:, about:,
 * blob:, and every other non-http(s) scheme (an executable/internal scheme in a
 * user tile must NEVER become clickable — T2-19).
 */
export function sanitizeShortcutUrl(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  let u: URL;
  try {
    u = new URL(trimmed);
  } catch {
    return null; // not an absolute URL; the UI may prepend https:// before calling
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return null;
  return u.href;
}

export interface AddResult {
  ok: boolean;
  error?: string;
  list: Shortcut[];
}

/** Add a shortcut. `idGen` supplies a stable id (the caller controls id source
 * so this stays pure/deterministic in tests). */
export function addShortcut(
  list: readonly Shortcut[],
  title: unknown,
  url: unknown,
  idGen: () => string
): AddResult {
  if (list.length >= MAX_SHORTCUTS) {
    return { ok: false, error: "too-many-shortcuts", list: [...list] };
  }
  const safeUrl = sanitizeShortcutUrl(url);
  if (safeUrl === null) {
    return { ok: false, error: "invalid-url", list: [...list] };
  }
  const sc: Shortcut = { id: idGen(), title: sanitizeTitle(title) || safeUrl, url: safeUrl };
  return { ok: true, list: [...list, sc] };
}

export function removeShortcut(list: readonly Shortcut[], id: string): Shortcut[] {
  return list.filter((s) => s.id !== id);
}

export function renameShortcut(list: readonly Shortcut[], id: string, title: unknown): Shortcut[] {
  return list.map((s) => (s.id === id ? { ...s, title: sanitizeTitle(title) || s.url } : s));
}

/** Move the shortcut with `id` to `newIndex` (clamped). Order persists for the
 * caller to store locally. */
export function reorderShortcut(list: readonly Shortcut[], id: string, newIndex: number): Shortcut[] {
  const from = list.findIndex((s) => s.id === id);
  if (from < 0) return [...list];
  const arr = [...list];
  const [item] = arr.splice(from, 1);
  const to = Math.max(0, Math.min(newIndex, arr.length));
  arr.splice(to, 0, item);
  return arr;
}

/** True when a stored URL is safe to open (defense-in-depth at open time too). */
export function isOpenable(url: unknown): boolean {
  return sanitizeShortcutUrl(url) !== null;
}
