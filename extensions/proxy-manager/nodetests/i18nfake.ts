// SPDX-License-Identifier: MPL-2.0
// browser.i18n.getMessage over the SHIPPED _locales catalogs, as Firefox does it:
// requested locale, then default_locale ("en"), else "". Substitutions fill
// $1..$9 inside each placeholder's `content`; `$NAME$` is replaced
// case-insensitively; `$$` is a literal dollar.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

type Entry = { message: string; placeholders?: Record<string, { content: string }> };
export type Catalog = Record<string, Entry>;

export function loadCatalog(locale: string): Catalog {
  return JSON.parse(
    readFileSync(fileURLToPath(new URL(`../_locales/${locale}/messages.json`, import.meta.url)), "utf8")
  ) as Catalog;
}

export function makeGetMessage(locale: string, catalogs?: Record<string, Catalog>) {
  const get = (l: string): Catalog => catalogs?.[l] ?? loadCatalog(l);
  const primary = get(locale);
  const fallback = locale === "en" ? primary : get("en");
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

/** Install a `browser.i18n` for a locale (merging into any existing global `browser`). */
export function installFakeI18n(locale = "en"): void {
  const g = globalThis as unknown as { browser?: Record<string, unknown> };
  g.browser = { ...(g.browser ?? {}), i18n: { getMessage: makeGetMessage(locale), getUILanguage: () => locale } };
}
