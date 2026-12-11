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
  classifyEndpoint,
  parseSettings,
  toStoredSettings
} from "./registry.js";

const KEY = "assistantSettings";
/**
 * storage.session key for a session-only API key. Lives in memory only. Its
 * value is `{ key, origin }`: the key is BOUND to the endpoint origin it was
 * entered for, and is handed to a provider only when that origin is the one the
 * stored configuration now names. Two contexts can read the settings at any
 * moment and the key and the record are written one after the other, so
 * without the binding a reader between the two writes (or after a failed second
 * write) could pair the key for one operator with the endpoint of another.
 */
const SESSION_KEY = "assistantSessionApiKey";

/** The origin a session key is bound to, from the endpoint it is entered for. */
function sessionOrigin(baseUrl: string | undefined): string | null {
  const r = classifyEndpoint("byok", baseUrl ?? "");
  return r.ok ? r.origin : null;
}

/** Outcome of a write. Never throws: a caller that cannot see a failure will
 * happily tell the user "saved" when nothing was saved. `warning` is set when
 * the write succeeded but a cleanup step did not; it never contains a key. */
export type SaveResult =
  | { ok: true; warning?: { code: "session-clear"; detail: string } }
  | {
      ok: false;
      /** What failed. The settings page turns this into a localized sentence. */
      code: "no-session-storage" | "session-set" | "write" | "forget";
      /** Raw diagnostic from the browser (never a key); not translated. */
      message: string;
      /** For "forget": which removals failed. */
      parts?: Array<{ what: "record" | "session"; detail: string }>;
    };

function describe(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/** True when this browser exposes storage.session (Firefox 115+; the manifest requires 145). */
export function sessionStorageAvailable(): boolean {
  const area = (browser.storage as { session?: browser.storage.StorageArea }).session;
  return !!area && typeof area.get === "function" && typeof area.set === "function";
}

function sessionArea(): browser.storage.StorageArea {
  return (browser.storage as unknown as { session: browser.storage.StorageArea }).session;
}

async function readSessionKey(): Promise<
  { state: "present"; key: string; origin: string } | { state: "missing" | "unavailable" }
> {
  if (!sessionStorageAvailable()) return { state: "unavailable" };
  try {
    const got = (await sessionArea().get(SESSION_KEY)) as Record<string, unknown>;
    const v = got[SESSION_KEY];
    // Only the bound shape is accepted. A bare string (written by a build that
    // did not bind keys) has no origin to check, so it is not trusted.
    if (v !== null && typeof v === "object") {
      const rec = v as Record<string, unknown>;
      if (typeof rec["key"] === "string" && rec["key"] !== "" && typeof rec["origin"] === "string") {
        return { state: "present", key: rec["key"], origin: rec["origin"] };
      }
    }
    return { state: "missing" };
  } catch {
    return { state: "unavailable" };
  }
}

/**
 * Read + VALIDATE the persisted settings, with a diagnostic. Whatever is in
 * storage.local is untrusted input: anything unreadable or unrecognised yields
 * the off-by-default baseline, so a corrupt record can never activate a
 * provider. The diagnostic is a code, never the offending value (the record can
 * hold an API key).
 *
 * For a session-only BYOK record the key is merged in from storage.session; if
 * it is not there (browser restarted, extension reloaded) the provider simply
 * has no key and therefore is not active — it is never recovered from disk.
 */
export async function loadSettingsResult(): Promise<SettingsLoad> {
  let raw: unknown;
  try {
    const got = (await browser.storage.local.get(KEY)) as Record<string, unknown>;
    raw = got[KEY];
  } catch {
    return { settings: { ...DEFAULT_SETTINGS }, problem: "storage-error", migrated: false };
  }
  const load = parseSettings(raw);
  const { settings } = load;
  if (settings.keyStorage === "session" && settings.provider?.id === "byok") {
    const k = await readSessionKey();
    load.sessionKey = k.state;
    if (k.state === "present") {
      if (k.origin === sessionOrigin(settings.provider.baseUrl)) {
        settings.provider = { ...settings.provider, apiKey: k.key };
      } else {
        // The held key was entered for a different endpoint: never pair it with
        // this one. The provider has no key and so is not active.
        load.sessionKey = "mismatch";
      }
    }
  }
  return load;
}

/** Read the persisted settings, falling back to the off-by-default baseline. */
export async function loadSettings(): Promise<AssistantSettings> {
  return (await loadSettingsResult()).settings;
}

/**
 * Persist settings in the current schema version. Reports failure, never throws.
 *
 * Key placement is part of the transaction, in an order that never leaves the
 * key in a place the user did not choose. The key and the record are two
 * writes, so what a concurrent reader can observe BETWEEN them is made safe by
 * binding the session key to its endpoint origin (see SESSION_KEY): the new key
 * next to the old record reads as a mismatch, which means "no key", never "this
 * key for that operator".
 *   session mode : put the key in storage.session FIRST, then write the record
 *                  (which toStoredSettings guarantees has no key). If the record
 *                  write fails the previous session value is restored. If
 *                  storage.session is unavailable the save is REFUSED — it never
 *                  falls back to storage.local.
 *   remember mode: write the record (with the key), then drop any session copy.
 * Writing the record replaces the whole object, which is what removes a
 * previously remembered key when switching to session mode.
 */
export async function saveSettings(settings: AssistantSettings): Promise<SaveResult> {
  const stored = toStoredSettings(settings);
  const wantsSessionKey =
    settings.keyStorage === "session" &&
    settings.enabled === true &&
    settings.provider?.id === "byok" &&
    !!settings.provider.apiKey;

  let previousSession: { had: boolean; value?: unknown } | null = null;
  if (wantsSessionKey) {
    if (!sessionStorageAvailable()) {
      return { ok: false, code: "no-session-storage", message: "no session storage" };
    }
    const origin = sessionOrigin(settings.provider!.baseUrl);
    if (origin === null) {
      return { ok: false, code: "session-set", message: "the endpoint is not valid, so the key cannot be bound to it" };
    }
    try {
      const got = (await sessionArea().get(SESSION_KEY)) as Record<string, unknown>;
      previousSession = { had: SESSION_KEY in got, value: got[SESSION_KEY] };
      await sessionArea().set({ [SESSION_KEY]: { key: settings.provider!.apiKey, origin } });
    } catch (e) {
      return { ok: false, code: "session-set", message: describe(e) };
    }
  }

  try {
    await browser.storage.local.set({ [KEY]: stored });
  } catch (e) {
    if (wantsSessionKey && previousSession) {
      try {
        if (previousSession.had) await sessionArea().set({ [SESSION_KEY]: previousSession.value });
        else await sessionArea().remove(SESSION_KEY);
      } catch {
        /* the key stays in memory only; nothing was written to disk */
      }
    }
    return { ok: false, code: "write", message: describe(e) };
  }

  // Committed. A session key that the committed settings do not call for is
  // discarded: remembered mode, a non-BYOK provider, or the assistant disabled.
  if (!wantsSessionKey && sessionStorageAvailable()) {
    try {
      await sessionArea().remove(SESSION_KEY);
    } catch (e) {
      return { ok: true, warning: { code: "session-clear", detail: describe(e) } };
    }
  }
  return { ok: true };
}

/**
 * Delete the persisted record outright, including any stored API key, AND the
 * session-only key. The two removals are attempted independently; the result
 * names whichever failed.
 */
export async function forgetSettings(): Promise<SaveResult> {
  const parts: Array<{ what: "record" | "session"; detail: string }> = [];
  try {
    await browser.storage.local.remove(KEY);
  } catch (e) {
    parts.push({ what: "record", detail: describe(e) });
  }
  if (sessionStorageAvailable()) {
    try {
      await sessionArea().remove(SESSION_KEY);
    } catch (e) {
      parts.push({ what: "session", detail: describe(e) });
    }
  }
  return parts.length === 0
    ? { ok: true }
    : { ok: false, code: "forget", message: parts.map((p) => p.detail).join("; "), parts };
}
