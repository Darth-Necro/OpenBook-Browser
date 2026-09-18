// SPDX-License-Identifier: MPL-2.0
// OpenBook Assistant — settings persistence. Browser glue only.
//
// The VALIDATION lives in registry.ts (parseSettings / toStoredSettings) next
// to the types it protects; this module only talks to storage.local and turns
// its failures into values instead of exceptions.

import {
  type AssistantSettings,
  type SettingsLoad,
  DEFAULT_SETTINGS,
  parseSettings,
  toStoredSettings
} from "./registry.js";

const KEY = "assistantSettings";

/** Outcome of a write. Never throws: a caller that cannot see a failure will
 * happily tell the user "saved" when nothing was saved. */
export type SaveResult = { ok: true } | { ok: false; message: string };

function describe(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/**
 * Read + VALIDATE the persisted settings, with a diagnostic. Whatever is in
 * storage.local is untrusted input: anything unreadable or unrecognised yields
 * the off-by-default baseline, so a corrupt record can never activate a
 * provider. The diagnostic is a code, never the offending value (the record can
 * hold an API key).
 */
export async function loadSettingsResult(): Promise<SettingsLoad> {
  let raw: unknown;
  try {
    const got = (await browser.storage.local.get(KEY)) as Record<string, unknown>;
    raw = got[KEY];
  } catch {
    return { settings: { ...DEFAULT_SETTINGS }, problem: "storage-error", migrated: false };
  }
  return parseSettings(raw);
}

/** Read the persisted settings, falling back to the off-by-default baseline. */
export async function loadSettings(): Promise<AssistantSettings> {
  return (await loadSettingsResult()).settings;
}

/** Persist settings in the current schema version. Reports failure, never throws. */
export async function saveSettings(settings: AssistantSettings): Promise<SaveResult> {
  try {
    await browser.storage.local.set({ [KEY]: toStoredSettings(settings) });
    return { ok: true };
  } catch (e) {
    return { ok: false, message: describe(e) };
  }
}

/** Delete the persisted record outright, including any stored API key. */
export async function forgetSettings(): Promise<SaveResult> {
  try {
    await browser.storage.local.remove(KEY);
    return { ok: true };
  } catch (e) {
    return { ok: false, message: describe(e) };
  }
}
