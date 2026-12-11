// SPDX-License-Identifier: MPL-2.0
// OpenBook — UI localization over the WebExtension i18n API.
// (Identical copy of extensions/ai-sidebar/src/i18n.ts — each extension ships its own.)
//
// Strings live in `_locales/<locale>/messages.json` (English = default_locale,
// Spanish = es). Firefox picks the locale from the BROWSER'S UI language and
// itself falls back to default_locale for a key missing in that locale. If a
// key is missing everywhere `t()` returns the KEY, deliberately visible, never
// an empty string: a blank label would be a silent accessibility failure.
//
// Static pages are marked up with
//   data-i18n="key"                       -> element text
//   data-i18n-attr="aria-label:key,placeholder:key2"  -> attributes
// Messages may contain <code>…</code> and <strong>…</strong> only; they are
// built into DOM nodes (no innerHTML), so a translated string can never inject
// markup beyond those two inert tags.

type Subs = string | string[] | undefined;

export function t(key: string, subs?: Subs): string {
  const api = (globalThis as { browser?: { i18n?: { getMessage?: (k: string, s?: Subs) => string } } }).browser?.i18n;
  let msg = "";
  try {
    msg = api?.getMessage?.(key, subs) ?? "";
  } catch {
    msg = "";
  }
  return msg !== "" ? msg : key;
}

/** Strip the two permitted tags: the plain-text form, for status lines and attributes. */
export function plain(text: string): string {
  return text.replace(/<\/?(code|strong)>/g, "");
}

const TAG = /<(code|strong)>(.*?)<\/\1>/g;

/** Replace an element's content with a message, turning the permitted tags into elements. */
export function setMessage(el: HTMLElement, text: string): void {
  if (!/<(code|strong)>/.test(text)) {
    el.textContent = text;
    return;
  }
  el.textContent = "";
  let last = 0;
  for (const m of text.matchAll(TAG)) {
    const at = m.index ?? 0;
    if (at > last) el.appendChild(el.ownerDocument.createTextNode(text.slice(last, at)));
    const child = el.ownerDocument.createElement(m[1]);
    child.textContent = m[2];
    el.appendChild(child);
    last = at + m[0].length;
  }
  if (last < text.length) el.appendChild(el.ownerDocument.createTextNode(text.slice(last)));
}

/** Localize every marked element under `root`, and the document's lang/title. */
export function applyI18n(root: Document | HTMLElement = document): void {
  if (typeof (root as Document).querySelectorAll !== "function") return; // non-DOM test doubles
  for (const el of Array.from(root.querySelectorAll<HTMLElement>("[data-i18n]"))) {
    setMessage(el, t(el.dataset["i18n"] ?? ""));
  }
  for (const el of Array.from(root.querySelectorAll<HTMLElement>("[data-i18n-attr]"))) {
    for (const pair of (el.dataset["i18nAttr"] ?? "").split(",")) {
      const [attr, key] = pair.split(":").map((s) => s.trim());
      if (attr && key) el.setAttribute(attr, plain(t(key)));
    }
  }
  const doc = root instanceof Document ? root : root.ownerDocument;
  try {
    const lang = (globalThis as { browser?: { i18n?: { getUILanguage?: () => string } } }).browser?.i18n?.getUILanguage?.();
    if (lang) doc.documentElement.lang = lang;
  } catch {
    /* keep the markup's lang */
  }
  const titleKey = doc.querySelector("title")?.getAttribute("data-i18n");
  if (titleKey) doc.title = plain(t(titleKey));
}
